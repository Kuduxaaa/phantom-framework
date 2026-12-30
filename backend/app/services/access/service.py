"""
Access checks: plan a run from a selection, run it, read it, judge it
again with a different owner, record findings and keep expectations
(`docs/guides/access-check.md`).

Running a check sends traffic, so it needs the testing grant and passes
through the same gates as every active tool: the workspace scope (each
request, inside the executor), the engagement rules, the agent quotas
and the emergency stop. By default only safe methods are sent; including
those that change data is an explicit choice. An agent can run a check
and read it, but cannot include unsafe methods without the active-testing
approval the user already uses, and never creates or changes accounts.
"""

from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.pacing import Pace
from app.core.access.content import Answer, read_content
from app.core.access.credentials import carries_credentials, credentials_of, matching_owner
from app.core.access.judge import ALARMING, row_facts, row_score, row_state, state_counts
from app.core.findings.remediation import CLOSED
from app.core.access.limits import MAX_FLOWS, MAX_ROWS, MAX_RUNNING, MAX_RUNS
from app.core.access.selection import request_key, sent_by_check, skip_reason
from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.assets.paths import template_path
from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.redaction import in_agent_call
from app.core.scope_patterns import netloc
from app.core.sessions.profile import ProfileValues
from app.models import AccessCheck, AccessExpectation, AccessRow, AccessStatus, Finding, ProxyFlow
from app.repositories import (
    AccessCheckRepository, AccessExpectationRepository, AccessRowRepository, ProxyFlowRepository,
)
from app.runtime.access import AccessRuntime
from app.schemas.access_checks import (
    AccessCheckCreate, AccessCheckRead, AccessCheckSummary, AccessCheckUpdate, AccessExpectationRead, AccessFindingCreate,
    AccessFindingRead, AccessPreview, AccessRowRead, AccessSelection,
)
from app.services.access.accounts import SIGNED_OUT, accounts_and_values, profile_id_of
from app.services.access.findings import leaked_to, wording
from app.services.access.views import read as read_check, row_read, summary
from app.services.base import BaseService
from app.services.finding_requests import FindingRequestService
from app.services.finding_service import FindingService
from app.services.session_profile_service import SessionProfileService
from app.services.workspace_service import WorkspaceService
from app.schemas.finding import FindingCreate
from app.schemas.target import TargetCreate
from app.services.target_service import TargetService


EVENT = 'access.updated'

PRIVILEGED_ROLES = frozenset({'admin', 'administrator', 'superadmin', 'superuser', 'root', 'staff', 'owner', 'manager'})


def _signed_in(flow: ProxyFlow) -> bool:
    """
    Whether a captured request carried credentials, so it can establish the
    owner of an endpoint for the authorization sweep.
    """

    return carries_credentials([tuple(pair) for pair in flow.request_headers or []])


def _worth(flow: ProxyFlow) -> tuple:
    """
    How well a capture stands for its endpoint; the higher is kept.
    """

    return flow.status_code is not None and flow.status_code < 400, _signed_in(flow)


def cover_flows(flows: List[ProxyFlow], hosts: Optional[set] = None) -> List[ProxyFlow]:
    """
    One representative captured request per endpoint for an authorization
    sweep, keyed by method, scheme, host, port and path. Keeping scheme and
    port in the key is what makes the same path reachable over HTTP and over
    HTTPS (or on another port) two endpoints, so one is not hidden behind
    the other; collapsing the many repeats of a single endpoint is what
    keeps those repeats from filling the flow cap and crowding others out. A
    capture that was answered without an error is preferred, so there is
    data to compare, then one that carries credentials, so the endpoint's
    owner is known; the engine replays each across every account regardless.
    Requests an earlier check sent are not captures and are ignored.
    """

    chosen: Dict[Any, ProxyFlow] = {}

    for flow in flows:
        if (hosts is not None and flow.host not in hosts) or sent_by_check(flow):
            continue

        endpoint = (flow.method, flow.scheme, flow.host, flow.port, flow.path)
        current = chosen.get(endpoint)

        if current is None or _worth(flow) > _worth(current):
            chosen[endpoint] = flow

    return list(chosen.values())


def privileged_role(role: Optional[str]) -> bool:
    """
    Whether an account's role marks it as privileged, so that reading
    other accounts' data is expected of it rather than a finding. Used to
    trust administrators automatically in a scan's authorization sweep.
    """

    if not role:
        return False

    value = role.strip().lower()

    return value in PRIVILEGED_ROLES or 'admin' in value


FIX_OTHER_ACCOUNT = (
    'Check on the server, for every request, that the signed-in account may use this resource: '
    'its owner for an object, its role for an administrative route. Refuse with 403 or 404 before '
    'the data is read, and do not rely on the interface hiding the link or on the id being hard to guess. '
    'Then send the linked request again as the other account and confirm it is refused.'
)

FIX_SIGNED_OUT = (
    'Require a valid session on this endpoint and answer 401 without one, before any data is read. '
    'Apply the check by default to every route and list the public ones explicitly. '
    'Then send the linked request again without credentials and confirm it is refused.'
)


class AccessService(BaseService):
    """
    Plan, run and read access checks.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: AccessRuntime):
        super().__init__(session, bus)

        self.runtime = runtime
        self.checks = AccessCheckRepository(session)
        self.rows = AccessRowRepository(session)
        self.expectations = AccessExpectationRepository(session)
        self.flows = ProxyFlowRepository(session)
        self.workspace = WorkspaceService(session, bus)
        self.profiles = SessionProfileService(session, bus, getattr(runtime, 'settings', None))

    async def _selected(self, ids: List[int]) -> List[ProxyFlow]:
        """
        The workspace's flows among `ids`, in capture order, capped.
        """

        rows = await self.flows.list(ProxyFlow.id.in_(sorted(set(ids))[:MAX_FLOWS]), order_by=[ProxyFlow.id])

        return rows

    async def _owner_of(self, flow: ProxyFlow, values: Dict[str, ProfileValues], default_owner: Optional[str]) -> Optional[str]:
        """
        The account a request was captured with: the one whose credentials
        it carries, else the check's declared owner.
        """

        sign_in = credentials_of([tuple(pair) for pair in flow.request_headers or []])

        if sign_in.empty:
            return None

        match = matching_owner(sign_in, values, flow.host, urlsplit(flow.url).path or '/')

        return match or default_owner

    async def preview(self, payload: AccessSelection) -> AccessPreview:
        """
        What a selection comes to before anything is sent.
        """

        require(Resource.WORKSPACE, Action.READ)

        workspace = await self.workspace.get()
        flows = await self._selected(payload.flow_ids)
        _accounts, values = await accounts_and_values(self.profiles, None, [])

        kept: List[ProxyFlow] = []
        seen: set = set()
        skipped: Dict[str, int] = {}
        hosts: set = set()
        out: set = set()
        owners: Dict[str, int] = {}
        unknown = 0
        changing = 0

        for flow in flows:
            reason = skip_reason(flow, payload.unsafe)
            key = request_key(flow)

            if reason is None and key in seen:
                reason = 'duplicate'

            if reason is not None:
                skipped[reason] = skipped.get(reason, 0) + 1

                continue

            seen.add(key)

            if not workspace.scope.allows(flow.url):
                out.add(flow.host)
                skipped['out_of_scope'] = skipped.get('out_of_scope', 0) + 1

                continue

            kept.append(flow)
            hosts.add(flow.host)

            if flow.method.upper() not in ('GET', 'HEAD'):
                changing += 1

            owner = await self._owner_of(flow, values, None)

            if owner is None:
                unknown += 1
            else:
                owners[owner] = owners.get(owner, 0) + 1

        capped = len(kept) > MAX_ROWS
        kept = kept[:MAX_ROWS]
        label = self._preview_label(len(kept), skipped, capped)

        return AccessPreview(
            requests     = len(kept),
            changing     = changing,
            capped       = capped,
            hosts        = sorted(hosts)[:50],
            out_of_scope = sorted(out)[:50],
            skipped      = skipped,
            owners       = owners,
            unknown      = unknown,
            label        = label,
        )

    @staticmethod
    def _preview_label(kept: int, skipped: Dict[str, int], capped: bool) -> str:
        """
        One sentence for the preview.
        """

        if not kept:
            return 'Nothing to check: every selected request was left out.'

        left = sum(skipped.values())
        tail = f', {left} left out' if left else ''
        cap = f' (the first {kept} of them will run)' if capped else ''

        return f'{kept} request{"s" if kept != 1 else ""} to check{tail}{cap}.'

    async def create(self, payload: AccessCheckCreate) -> AccessCheckRead:
        """
        Plan a check and start it.

        Raises:
            PermissionDeniedError: An agent asks for unsafe methods without
                the active-testing approval path.
            InvalidValueError: Nothing to check.
            InvalidStateError: Too many checks already run.
        """

        require(Resource.TESTING, Action.EXECUTE)

        if payload.unsafe and in_agent_call():
            raise PermissionDeniedError(
                'Including methods that change data is an active-testing choice the user makes; an agent cannot start an unsafe access check. '
                'To test a state-changing request as a given account, replay it with flow_replay and from_flow_id (the captured session is restored) and compare the answers.',
                details = {'field': 'unsafe'},
            )

        workspace = await self.workspace.get()

        async with self.runtime.lock:
            if await self.checks.running() >= MAX_RUNNING:
                raise InvalidStateError(f'A workspace runs at most {MAX_RUNNING} access checks at once; wait for one to finish', details={'limit': MAX_RUNNING})

            accounts, values = await accounts_and_values(self.profiles, payload.profile_ids, payload.trusted)
            flows = await self._planned(workspace, payload)

            if not flows:
                raise InvalidValueError('None of the selected requests can be checked', details={'field': 'flow_ids'})

            check = await self._store_check(payload, accounts)
            previous = await self._previous_rows(check.id)
            await self._store_rows(check, flows, values, payload, previous)
            await self.commit()
            await self.session.refresh(check)

            self.runtime.launch(check.id, in_agent_call())

        await self.checks.prune(MAX_RUNS)
        await self.commit()
        await self._announce('started', check)

        return await self.get(check.id)

    async def sweep(self, hosts: Optional[set] = None, agent: bool = False, scan_id: Optional[int] = None, pace: Optional[Pace] = None, gateway: Iterable[str] = ()) -> Optional[Dict[str, Any]]:
        """
        Run an authorization sweep as part of a scan: replay the workspace's
        in-scope captured requests across every saved account and record a
        finding for each request another account could read or that was
        served signed out. Uses the same engine and judge as the Access
        check tool, so the findings and their zero false-positive bar are
        identical; findings de-duplicate, so repeated scans do not pile up.

        Accounts whose role marks them as privileged (an administrator) are
        trusted: reading another account's data is their job, so it is not
        reported, and the finding for a leak names the least-privileged
        account that saw it (a customer reading another customer's order),
        not an administrator whose access is expected.

        Args:
            hosts: Restrict to captured requests of these hosts (the scanned
                target); None checks every in-scope host.
            agent: Whether an agent drives the scan.
            scan_id: The scan to attach recorded findings to, so they show
                among that scan's findings.
            gateway: Names of the headers the scan adds to every request.

        Returns:
            {'check_id', 'finding_ids', 'error'} for a sweep that ran
            (`error` says why it stopped before the end), or
            {'skipped': reason} when it could not: 'no_accounts' when no
            account is saved to replay requests as, 'no_requests' when the
            target has no captured request to replay.
        """

        require(Resource.TESTING, Action.EXECUTE)

        accounts, values = await accounts_and_values(self.profiles, None, [])

        if not any(account['key'] != SIGNED_OUT for account in accounts):
            return {'skipped': 'no_accounts'}

        trusted = [account['key'] for account in accounts if privileged_role(account.get('role'))]

        if trusted:
            accounts, values = await accounts_and_values(self.profiles, None, trusted)

        workspace = await self.workspace.get()
        rows = await self.flows.captured_on(hosts)
        flow_ids = [flow.id for flow in cover_flows(rows, hosts) if skip_reason(flow, False) is None]

        if not flow_ids:
            return {'skipped': 'no_requests'}

        payload = AccessCheckCreate(flow_ids=flow_ids[:MAX_FLOWS], unsafe=False, trusted=trusted, name='Scan authorization sweep')
        planned = await self._planned(workspace, payload)

        if not planned:
            return {'skipped': 'no_requests'}

        check = await self._store_check(payload, accounts)
        previous = await self._previous_rows(check.id)
        await self._store_rows(check, planned, values, payload, previous)
        await self.commit()
        await self.session.refresh(check)

        await self.runtime.run_blocking(check.id, agent, pace, gateway)
        await self.session.refresh(check)
        finding_ids = await self._record_alarming(check.id, scan_id)

        return {'check_id': check.id, 'finding_ids': finding_ids, 'error': check.error}

    async def _record_alarming(self, check_id: int, scan_id: Optional[int] = None) -> List[int]:
        """
        Record a finding for every alarming row of a finished check, and
        attach them to the scan that is running the sweep. Safe to repeat:
        a weakness already recorded is re-linked, not duplicated, and one
        that was dismissed stays dismissed.

        Returns:
            The open findings the check shows.
        """

        recorded: List[int] = []

        for row in await self.rows.of(check_id):
            if row.state not in ALARMING or row.finding_id is not None:
                continue

            try:
                result = await self.record_finding(check_id, row.id, AccessFindingCreate(), create_target=scan_id is None, asked=False)

            except (InvalidValueError, InvalidStateError, NotFoundError, PermissionDeniedError):
                continue

            recorded.append(result.finding_id)

        recorded = list((await self.session.execute(
            select(Finding.id).where(Finding.id.in_(recorded), Finding.status.not_in(CLOSED)).order_by(Finding.id)
        )).scalars())

        if scan_id is not None and recorded:
            await self.session.execute(update(Finding).where(Finding.id.in_(recorded)).values(scan_id=scan_id, source='scan'))
            await self.commit()

            # The findings now belong to this scan: tell live views, or the
            # scan's own result list shows only the signature findings while
            # these sit in the global view with the scan id they were born
            # without.
            findings = FindingService(self.session, self.bus)

            for finding_id in recorded:
                await findings.announce_updated(finding_id)

        return recorded

    async def _planned(self, workspace, payload: AccessSelection) -> List[ProxyFlow]:
        """
        The in-scope, non-duplicate, checkable flows of a selection, capped.
        """

        flows = await self._selected(payload.flow_ids)
        kept: List[ProxyFlow] = []
        seen: set = set()

        for flow in flows:
            if skip_reason(flow, payload.unsafe) is not None or not workspace.scope.allows(flow.url):
                continue

            key = request_key(flow)

            if key in seen:
                continue

            seen.add(key)
            kept.append(flow)

        return kept[:MAX_ROWS]

    async def _store_check(self, payload: AccessCheckCreate, accounts: List[Dict[str, Any]]) -> AccessCheck:
        """
        The check row, before its rows.
        """

        previous = await self.checks.newest(1)
        name = payload.name or self._default_name(payload)
        check = AccessCheck(
            previous_id = previous[0].id if previous else None,
            name        = name,
            status      = AccessStatus.RUNNING.value,
            actor       = 'agent' if in_agent_call() else 'user',
            accounts    = accounts,
            options     = {'unsafe': payload.unsafe, 'rate': payload.rate, 'owner': payload.owner, 'trusted': payload.trusted},
            skipped     = {},
            counts      = {},
        )

        return await self.checks.add(check)

    @staticmethod
    def _default_name(payload: AccessCheckCreate) -> str:
        """
        A name for an unnamed check.
        """

        return f'Access check of {len(payload.flow_ids)} request{"s" if len(payload.flow_ids) != 1 else ""}'

    async def _previous_rows(self, check_id: int) -> Dict[str, AccessRow]:
        """
        The rows of the most recent earlier check, by request, to say what
        changed.
        """

        earlier = [check for check in await self.checks.newest(2) if check.id != check_id]

        return await self.rows.by_key(earlier[0].id) if earlier else {}

    async def _store_rows(self, check: AccessCheck, flows: List[ProxyFlow], values: Dict[str, ProfileValues], payload: AccessCheckCreate, previous: Dict[str, AccessRow]) -> None:
        """
        One waiting row per request, with its owner and facts worked out.
        """

        expectations = {(item.method, item.host, item.pattern) for item in await self.expectations.of()}
        skipped: Dict[str, int] = {}

        for position, flow in enumerate(flows):
            owner = await self._owner_of(flow, values, payload.owner)
            content = self._owner_content(flow)
            facts = row_facts(flow.method, flow.path, flow.query, content, carries_credentials([tuple(pair) for pair in flow.request_headers or []]))
            pattern = template_path(flow.path)
            expected = (flow.method.upper(), flow.host, pattern) in expectations
            key = request_key(flow)
            before = previous.get(key)

            self.session.add(AccessRow(
                check_id     = check.id,
                position     = position,
                flow_id      = flow.id,
                request_key  = key,
                method       = flow.method,
                scheme       = flow.scheme,
                host         = flow.host,
                port         = flow.port,
                path         = flow.path,
                query        = flow.query,
                pattern      = pattern,
                status_code  = flow.status_code,
                owner        = owner,
                facts        = facts.__dict__,
                cells        = {},
                state        = 'expected' if expected else 'waiting',
                note         = 'expected' if expected else None,
                change       = before.state if before is not None else None,
            ))

        check.total = len(flows)
        check.skipped = skipped

    def _owner_content(self, flow: ProxyFlow):
        """
        The content of the captured answer, for planning facts.
        """

        return read_content(Answer(
            status    = flow.status_code,
            headers   = [tuple(pair) for pair in flow.response_headers or []],
            body      = flow.response_body or b'',
            size      = flow.response_size or 0,
            truncated = bool(flow.response_truncated),
            error     = flow.error,
        ))

    async def list(self) -> List[AccessCheckSummary]:
        """
        A workspace's checks, newest first.
        """

        require(Resource.WORKSPACE, Action.READ)

        await self.workspace.get()

        return [summary(check) for check in await self.checks.newest(MAX_RUNS)]

    async def owned(self, check_id: int) -> AccessCheck:
        check = await self.checks.get(check_id)

        if check is None:
            raise NotFoundError('Access check', check_id)

        return check

    async def get(self, check_id: int) -> AccessCheckRead:
        """
        A check with its rows, the ones that matter first.
        """

        require(Resource.WORKSPACE, Action.READ)

        check = await self.owned(check_id)
        rows = await self.rows.of(check_id)

        return read_check(check, rows)

    async def cancel(self, check_id: int) -> AccessCheckSummary:
        """
        Stop a running check; its rows so far are kept.
        """

        require(Resource.TESTING, Action.EXECUTE)

        check = await self.owned(check_id)

        if check.status != AccessStatus.RUNNING.value:
            raise InvalidStateError(f'A {check.status} check cannot be cancelled', details={'status': check.status})

        self.runtime.cancel(check_id)

        return summary(check)

    async def rerun(self, check_id: int) -> AccessCheckRead:
        """
        Run the same requests again, as the same accounts, to see what a
        fix changed.
        """

        require(Resource.TESTING, Action.EXECUTE)

        check = await self.owned(check_id)
        rows = await self.rows.of(check_id)
        profile_ids = [profile_id_of(account['key']) for account in check.accounts if profile_id_of(account['key']) is not None]
        options = check.options or {}

        payload = AccessCheckCreate(
            flow_ids    = [row.flow_id for row in rows] or [0],
            unsafe      = bool(options.get('unsafe')),
            name        = f'{check.name} (rerun)',
            profile_ids = profile_ids or None,
            owner       = options.get('owner'),
            trusted     = options.get('trusted') or [],
            rate        = float(options.get('rate') or 5.0),
        )

        return await self.create(payload)

    async def remove(self, check_id: int) -> None:
        """
        Delete a check and its rows.
        """

        require(Resource.TESTING, Action.EXECUTE)

        check = await self.owned(check_id)

        if check.status == AccessStatus.RUNNING.value:
            self.runtime.cancel(check_id)

            raise InvalidStateError('Cancel the check before deleting it', details={'status': check.status})

        await self.checks.remove([check_id])
        await self.commit()
        await self.announce('access.deleted', {'id': check_id})

    async def update(self, check_id: int, payload: AccessCheckUpdate) -> AccessCheckRead:
        """
        Rename, or read the results again with other trusted accounts
        (nothing is sent).
        """

        require(Resource.WORKSPACE, Action.UPDATE)

        check = await self.owned(check_id)
        fields = payload.model_fields_set

        if 'name' in fields and payload.name:
            check.name = payload.name

        if 'trusted' in fields and payload.trusted is not None:
            options = dict(check.options or {})
            options['trusted'] = payload.trusted
            check.options = options
            await self._rejudge(check)

        await self.commit()

        return await self.get(check_id)

    async def _rejudge(self, check: AccessCheck) -> None:
        """
        Recompute every finished row's state and score from its stored
        cells, under the row's owner and trusted accounts.
        """

        trusted = (check.options or {}).get('trusted') or []
        rows = await self.rows.of(check.id)

        for row in rows:
            if not row.cells:
                continue

            expected = row.note == 'expected'
            row.state = row_state(row.facts or {}, row.cells, row.owner, trusted, expected, row.comparable)
            row.score = row_score(row.state, row.facts or {}, row.cells, row.owner, trusted)

        check.counts = state_counts(row.state for row in rows)

    async def mark(self, row_id: int, expected: bool) -> AccessRowRead:
        """
        Mark a row's address as fine for everybody, or take the mark off;
        reruns stay quiet about a marked address.
        """

        require(Resource.WORKSPACE, Action.UPDATE)

        row = await self.rows.get(row_id)

        if row is None:
            raise NotFoundError('Access row', row_id)

        check = await self.owned(row.check_id)

        if expected:
            if await self.expectations.find(row.method.upper(), row.host, row.pattern) is None:
                self.session.add(AccessExpectation(method=row.method.upper(), host=row.host, pattern=row.pattern[:1024]))
        else:
            found = await self.expectations.find(row.method.upper(), row.host, row.pattern)

            if found is not None:
                await self.session.delete(found)

        trusted = (check.options or {}).get('trusted') or []

        for sibling in await self.rows.of(row.check_id):
            if sibling.method.upper() == row.method.upper() and sibling.host == row.host and sibling.pattern == row.pattern:
                sibling.note = 'expected' if expected else None
                sibling.state = row_state(sibling.facts or {}, sibling.cells or {}, sibling.owner, trusted, expected, sibling.comparable)
                sibling.score = row_score(sibling.state, sibling.facts or {}, sibling.cells or {}, sibling.owner, trusted)

        rows = await self.rows.of(row.check_id)
        check.counts = state_counts(item.state for item in rows)
        await self.commit()
        await self.session.refresh(row)

        return row_read(row)

    async def expectations_of(self) -> List[AccessExpectationRead]:
        """
        Every address marked as fine for everybody in a workspace.
        """

        require(Resource.WORKSPACE, Action.READ)

        await self.workspace.get()

        return [AccessExpectationRead(id=item.id, method=item.method, host=item.host, pattern=item.pattern, created_at=item.created_at) for item in await self.expectations.of()]

    async def forget_expectation(self, expectation_id: int) -> None:
        """
        Take an expectation off.
        """

        require(Resource.WORKSPACE, Action.UPDATE)

        found = await self.session.get(AccessExpectation, expectation_id)

        if found is None:
            raise NotFoundError('Expectation', expectation_id)

        await self.session.delete(found)
        await self.commit()

    async def record_finding(self, check_id: int, row_id: int, payload: AccessFindingCreate, create_target: bool = True, asked: bool = True) -> AccessFindingRead:
        """
        Record a finding from a row, with both requests as evidence.

        Args:
            check_id: The check.
            row_id: A row of it that shows a leak.
            payload: Which account to report, if one is chosen.
            create_target: Whether a host without a target gets one.
            asked: Whether someone asked for this finding. A sweep records
                on its own, and then a weakness that was dismissed or
                fixed stays with that finding instead of coming back.
        """

        require(Resource.FINDINGS, Action.CREATE)

        check = await self.owned(check_id)
        row = await self.rows.get(row_id)

        if row is None or row.check_id != check_id:
            raise NotFoundError('Access row', row_id)

        if row.state not in ALARMING:
            raise InvalidStateError(
                'Only a request flagged as a leak (another account read the owner\'s data, or it was served signed out) can become a finding',
                details = {'state': row.state},
            )

        if row.finding_id is not None:
            try:
                existing = await FindingService(self.session, self.bus).get(row.finding_id)

            except NotFoundError:
                row.finding_id = None

            else:
                return AccessFindingRead(finding_id=existing.id, title=existing.title, row=row_read(row))

        trusted = (check.options or {}).get('trusted') or []
        account_key = leaked_to(row, trusted, payload.account)

        if account_key is None:
            raise InvalidValueError('No account received the owner\'s data for this request', details={'row_id': row_id})

        account = next((item for item in check.accounts if item['key'] == account_key), {'name': account_key, 'role': None})
        title, impact = wording(row, account.get('name', account_key), account.get('role'), account_key == SIGNED_OUT)
        target_id = await self._target_for(row.host, create_target)
        signed_out = account_key == SIGNED_OUT
        affected_url = f'{row.scheme}://{netloc(row.scheme, row.host, row.port)}{row.path}'
        cwe = 'CWE-306' if signed_out else 'CWE-639'
        fix = FIX_SIGNED_OUT if signed_out else FIX_OTHER_ACCOUNT

        findings = FindingService(self.session, self.bus)
        existing = await findings.findings.find_weakness_duplicate(target_id, cwe, affected_url, None, prefer_open=True)

        if existing is not None and (not asked or existing.status not in CLOSED):
            row.finding_id = existing.id
            existing.remediation = existing.remediation or fix
            await self.commit()
            await self.session.refresh(row)

            return AccessFindingRead(finding_id=existing.id, title=existing.title, row=row_read(row))

        finding = await findings.create(FindingCreate(
            target_id    = target_id,
            title        = title,
            severity     = 'high',
            affected_url = affected_url,
            affected_parameter = None,
            description  = impact,
            remediation  = fix,
            confidence   = 'firm',
            cwe_id       = cwe,
        ))

        links = FindingRequestService(self.session, self.bus)
        owner_flow = row.baseline_flow_id if row.baseline_flow_id is not None else row.flow_id
        account_flow = (row.cells or {}).get(account_key, {}).get('flow_id')

        if owner_flow is not None:
            await links.link(finding.id, owner_flow, 'The owner\'s request and answer')

        if account_flow is not None:
            await links.link(finding.id, account_flow, f'Sent as {"signed out" if account_key == SIGNED_OUT else account.get("name", account_key)}')

        row.finding_id = finding.id
        await self.commit()
        await self.session.refresh(row)

        return AccessFindingRead(finding_id=finding.id, title=title, row=row_read(row))

    async def _target_for(self, host: str, create: bool = True) -> int:
        """
        The target for a host. A sweep that is part of a scan (`create`
        False) never makes one, so a target deleted mid-scan is not brought
        back; it raises NotFoundError instead, and the row is skipped.
        """

        targets = TargetService(self.session, self.bus)
        existing = await targets.targets.find_by_identifier(host)

        if existing is not None:
            return existing.id

        if not create:
            raise NotFoundError('Target', host)

        created = await targets.create(TargetCreate(identifier=host))

        return created.id

    async def _announce(self, action: str, check: AccessCheck) -> None:
        await self.announce(EVENT, {'action': action, 'check': summary(check).model_dump(mode='json')})
