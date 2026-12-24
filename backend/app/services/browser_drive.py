"""
Driving the research browser: for an agent step by step, for the user in
the live view (`docs/guides/research-browser.md`).

An agent's step passes the scope, the emergency stop and the engagement
rules. A step that submits, deletes or pays, and any request that changes
data, waits for the user's approval; without it the request is held back
and the step says so. Each step is recorded with the requests, console
messages and dialogs it caused, and a picture.
"""

import asyncio
import time

from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple
from urllib.parse import urldefrag, urlsplit

from sqlalchemy import func, select

from app.core.agents.context import current_principal, in_agent_call, require
from app.core.agents.permissions import Action, Resource
from app.core.browser.driver import DriverError
from app.core.browser.guard import ran_payload, risk_of
from app.core.browser.tab import Activity, Tab
from app.core.exceptions import ApprovalRequiredError, InvalidStateError, InvalidValueError, NotFoundError, PermissionDeniedError, PhantomError, ScopeViolationError
from app.core.scope import extract_host
from app.core.scope_resolve import resolved_refusal
from app.models import BrowserStep, ProxyFlow, SessionProfile, Vault
from app.runtime.browser_drive import MAIN, BrowserDriveRuntime, Seat
from app.runtime.safety import refuse_if_halted
from app.repositories.reach import own_policy
from app.schemas.browser_drive import (
    BrowserAccountSave,
    BrowserAct,
    BrowserControl,
    BrowserDriveRead,
    BrowserEvidenceRead,
    BrowserInput,
    BrowserOpen,
    BrowserProof,
    BrowserResult,
    BrowserSeatCreate,
    BrowserSeatRead,
    BrowserStepEvidence,
    BrowserStepRead,
)
from app.schemas.files.attachment import AttachmentCreate
from app.schemas.session_profiles import CookieInput, SessionProfileCreate, SessionProfileRead, SessionProfileUpdate
from app.services.agent_approvals import gate, stored_mode
from app.services.base import BaseService
from app.services.files.facade import FileServices
from app.services.files.records import single
from app.services.finding_requests import FindingRequestService
from app.services.session_profile_service import SessionProfileService


STEP_EVENT = 'browser.step'

KEPT_STEPS = 500

LINKED_KINDS = frozenset({'Document', 'XHR', 'Fetch', 'Other', 'Ping'})

MAX_LINKED = 10

ACT_TEXT = 3000

PROOF_SESSION = 'proof'


def own_url(value: str) -> str:
    """
    An http(s) address as typed, `http://` added to a bare host.
    """

    url = value if '://' in value else f'http://{value}'
    parts = urlsplit(url)

    if parts.scheme.lower() not in ('http', 'https') or not parts.hostname:
        raise InvalidValueError('Only http and https addresses are opened', details={'field': 'url'})

    return url


def user_only() -> None:
    if in_agent_call():
        raise PermissionDeniedError('This part of the research browser is for the user')


class BrowserDriveService(BaseService):
    """
    Browser use cases shared by REST and MCP.
    """

    def __init__(self, session: Any, container: Any, files: Optional[FileServices] = None):
        super().__init__(session, container.bus)

        self.container = container
        self.drive: BrowserDriveRuntime = container.drive
        self.files = files or FileServices(session, container.bus, container.files)

    @property
    def pictures(self) -> Path:
        return self.container.settings.BROWSER_DIR / 'steps'

    async def vault(self, vault_id: int) -> Vault:
        vault = await self.session.get(Vault, vault_id)

        if vault is None:
            raise NotFoundError('Workspace', vault_id)

        return vault

    def seat_read(self, seat: Seat) -> BrowserSeatRead:
        return BrowserSeatRead(
            name=seat.name, isolated=seat.context_id is not None, profile_id=seat.profile_id, holder=seat.holder, by=seat.by,
            live=seat.live, busy=seat.lock.locked(), url=seat.tab.page.url if seat.live else None,
        )

    async def state(self, vault_id: int) -> BrowserDriveRead:
        """
        Whether the browser is open, and its sessions.
        """

        require(Resource.TESTING, Action.READ, vault_id)
        await self.vault(vault_id)

        return BrowserDriveRead(running=self.container.browser.session(vault_id) is not None, windowed=not self.container.browser.headless, sessions=[self.seat_read(seat) for seat in self.drive.seats(vault_id)])

    async def open_session(self, vault_id: int, payload: BrowserSeatCreate) -> BrowserSeatRead:
        """
        Open an isolated session, signed in as an account when one is
        given.
        """

        require(Resource.TESTING, Action.EXECUTE, vault_id)

        return self.seat_read(await self._seat(vault_id, payload.name, payload.profile_id, create=True))

    async def _seat(self, vault_id: int, name: Optional[str], profile_id: Optional[int] = None, create: bool = False) -> Seat:
        """
        The named session. A session account of that name opens a session
        signed in as it.
        """

        vault = await self.vault(vault_id)
        policy = vault.scope

        if name == MAIN:
            await self.drive.room(vault_id, launch=True)
            seat = await self.drive.seat(vault_id, MAIN)
            seat.policy, seat.trusted = policy, await own_policy(self.session, vault, seat.visited)

            return seat

        known = next((seat for seat in self.drive.seats(vault_id) if seat.name == name), None) if profile_id is None else None

        if known is not None:
            known.policy, known.trusted = policy, await own_policy(self.session, vault, known.visited)

            return known

        query = select(SessionProfile).where(SessionProfile.vault_id == vault_id)
        query = query.where(SessionProfile.id == profile_id) if profile_id is not None else query.where(func.lower(SessionProfile.name) == (name or '').lower())
        profile = (await self.session.execute(query)).scalar_one_or_none()

        if profile is None and (profile_id is not None or not create):
            raise NotFoundError('Session account' if profile_id is not None else 'Browser session', profile_id or name)

        values = await SessionProfileService(self.session, self.bus, self.container.settings).values(vault_id, profile.id) if profile is not None else None
        wanted = name or profile.name
        profile_key = profile.id if profile is not None else None
        await self.session.commit()

        seat = await self.drive.open_seat(vault_id, wanted, policy, profile_key, values)
        seat.trusted = await own_policy(self.session, vault)

        return seat

    async def close_session(self, vault_id: int, name: str) -> None:
        require(Resource.TESTING, Action.EXECUTE, vault_id)
        await self.drive.close_seat(vault_id, name)

    async def control(self, vault_id: int, name: str, payload: BrowserControl) -> BrowserSeatRead:
        """
        Take a session over from the agent, or give it back (user only).
        """

        user_only()
        seat = await self._seat(vault_id, name)

        if payload.holder == 'user':
            await self.drive.tab(vault_id, seat)

        await self.drive.hold(seat, payload.holder)
        await self.drive.announce(vault_id)

        return self.seat_read(seat)

    async def _allowed(self) -> bool:
        """
        Whether this caller may change data without asking.
        """

        principal = current_principal()

        if principal is None or not principal.is_agent or principal.cleared:
            return True

        return await stored_mode(self.session, self.container.settings.AGENT_APPROVALS) == 'allowed'

    async def _run(self, vault_id: int, seat: Seat, action: str, target: Optional[str], perform: Callable[[Tab], Awaitable[None]], *, host: Optional[str], page_id: Optional[str] = None, reason: Optional[Callable[[Tab], Awaitable[Optional[Tuple[str, str]]]]] = None, prove: Optional[str] = None, text: int = ACT_TEXT) -> BrowserResult:
        """
        One step: admitted, approved when it must be, performed while the
        page is guarded, and recorded.
        """

        agent = in_agent_call()
        principal = current_principal()
        by = (principal.token_label or (f'agent {principal.agent_id}' if principal.agent_id else 'an agent')) if agent else None

        if agent and seat.holder == 'user':
            raise InvalidStateError('The user has taken over this browser session. Wait until they give it back, or use another session.', details={'session': seat.name})

        refuse_if_halted(self.container.safety, 'browser')
        vault = await self.vault(vault_id)
        allowed = await self._allowed()

        async with seat.lock:
            if agent and seat.holder == 'user':
                raise InvalidStateError('The user has taken over this browser session', details={'session': seat.name})

            started = time.monotonic()
            tab = await self.drive.tab(vault_id, seat, page_id)
            changes, risk = allowed, None

            if reason is not None:
                risk = await reason(tab)

                if risk is not None:
                    target = risk[0]

            if host is None:
                host = extract_host(tab.page.url) if tab.page.url.startswith('http') else None

            if host is not None:
                await self.container.engagement.authorize(vault, 'browse', host, count=1)

            if agent and not allowed and risk is not None and risk[1]:
                detail = f'{action} {target or ""} on {urlsplit(tab.page.url).path or "/"}: {risk[1]}'.replace('  ', ' ')

                try:
                    await gate(self.container.session_factory, self.bus, self.container.settings.AGENT_APPROVALS, vault_id, 'browser', host, detail)

                except ApprovalRequiredError as error:
                    if not principal.prompted:
                        await self._record(vault_id, seat, action, target, 'held', risk[1], Activity(), None, None, started, by, tab.page.url)

                    raise error

                changes = True

            await self.session.commit()
            await self.drive.hold(seat, 'agent' if agent else 'user' if seat.holder == 'user' else None, by, changes)
            await self.drive.announce(vault_id)

            before = (await self.session.execute(select(func.max(ProxyFlow.id)).where(ProxyFlow.vault_id == vault_id))).scalar_one() or 0
            await self.session.commit()

            tab.begin()
            status, note, failure, page = 'done', None, None, None

            try:
                await perform(tab)
                await tab.settle()

            except (PhantomError, TimeoutError) as error:
                status, note, failure = 'failed', str(error) or 'The page did not answer in time', error

            finally:
                if agent and changes and not allowed:
                    await self._quiet(self.drive.hold(seat, 'agent', by, False))

            activity = tab.activity
            picture = await self._quiet(tab.picture())

            if status == 'done':
                page = await self._quiet(tab.view(text))
                held = activity.held

                if held:
                    status, note = 'held', f'{held[0]["method"]} {urlsplit(held[0]["url"]).path or "/"} was held back: it changes data. Repeat with allow_changes to ask the user.'

                elif activity.popups:
                    note = f'The page opened a new window: {activity.popups[0]}'

            await self._link(vault_id, seat, activity, before)
            step = await self._record(vault_id, seat, action, target, status, note, activity, picture, ran_payload(prove, [item['message'] for item in activity.dialogs]) if prove else None, started, by, (page or {}).get('url') or tab.page.url, (page or {}).get('title'))

            if agent:
                self.drive.rest(vault_id, seat)

        await self.drive.announce(vault_id)

        if failure is not None and not isinstance(failure, (InvalidStateError, DriverError, TimeoutError)):
            raise failure

        return BrowserResult(step=step, page=page)

    @staticmethod
    async def _quiet(work: Awaitable[Any]) -> Any:
        """
        The result, or None when the page went away meanwhile.
        """

        try:
            return await work

        except (PhantomError, TimeoutError):
            return None

    async def _link(self, vault_id: int, seat: Seat, activity: Activity, before: int) -> None:
        """
        Name the captured flow behind each request the step made.
        """

        wanted = [item for item in activity.requests if item['status'] and not item.get('blocked') and item['kind'] not in ('WebSocket',)]

        if not wanted:
            return

        for attempt in range(6):
            query = select(ProxyFlow).where(ProxyFlow.vault_id == vault_id, ProxyFlow.id > before).order_by(ProxyFlow.id).limit(600)

            if seat.context_id is not None:
                query = query.where(ProxyFlow.session_label == seat.name)

            found: Dict[Tuple[str, str], List[int]] = {}

            for flow in (await self.session.execute(query)).scalars():
                found.setdefault((flow.method, flow.url), []).append(flow.id)

            await self.session.commit()

            for item in wanted:
                ids = found.get((item['method'], urldefrag(item['url']).url))

                if ids and 'flow_id' not in item:
                    item['flow_id'] = ids.pop(0)

            if all('flow_id' in item for item in wanted if item['kind'] in LINKED_KINDS):
                return

            await asyncio.sleep(0.25)

    async def _record(self, vault_id: int, seat: Seat, action: str, target: Optional[str], status: str, note: Optional[str], activity: Activity, picture: Optional[bytes], proof: Optional[str], started: float, by: Optional[str], url: Optional[str], title: Optional[str] = None) -> BrowserStepRead:
        """
        Keep a step and its picture, and drop the oldest past the limit.
        """

        step = BrowserStep(
            vault_id=vault_id, session=seat.name, actor='agent' if by else 'user', agent_label=by, action=action, target=(target or '')[:500] or None, url=(url or '')[:2048] or None, title=(title or '')[:300] or None,
            status=status, note=note, requests=activity.requests, console=activity.console, dialogs=activity.dialogs, proof=proof, picture=picture is not None, duration_ms=int((time.monotonic() - started) * 1000),
        )
        self.session.add(step)
        await self.session.flush()

        if picture is not None:
            path = self.picture_path(vault_id, step.id)
            await asyncio.to_thread(self._store, path, picture)

        for old in (await self.session.execute(select(BrowserStep).where(BrowserStep.vault_id == vault_id).order_by(BrowserStep.id.desc()).offset(KEPT_STEPS))).scalars():
            self.picture_path(vault_id, old.id).unlink(missing_ok=True)
            await self.session.delete(old)

        await self.session.commit()
        await self.session.refresh(step)
        read = BrowserStepRead.model_validate(step)
        await self.announce(STEP_EVENT, read.model_dump(mode='json'), vault_id=vault_id)

        return read

    def picture_path(self, vault_id: int, step_id: int) -> Path:
        return self.pictures / f'vault-{vault_id}' / f'{step_id}.jpg'

    @staticmethod
    def _store(path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    async def open(self, vault_id: int, name: str, payload: BrowserOpen, text: int = ACT_TEXT) -> BrowserResult:
        """
        Open an address of the vault's scope in a session.

        Raises:
            ScopeViolationError: An agent asked for an address outside it.
        """

        require(Resource.TESTING, Action.EXECUTE, vault_id)
        url = own_url(payload.url)
        vault = await self.vault(vault_id)

        if in_agent_call() and (not vault.scope.allows(url) or await resolved_refusal(vault.scope, extract_host(url))):
            raise ScopeViolationError(extract_host(url), vault.name)

        seat = await self._seat(vault_id, name, create=True)

        if not in_agent_call():
            seat.visited.add(extract_host(url))
            seat.trusted = await own_policy(self.session, vault, seat.visited)

        async def risk(_tab: Tab) -> Tuple[str, str]:
            return url, risk_of({'name': '', 'href': url}) or ''

        return await self._run(vault_id, seat, 'open', url, lambda tab: tab.goto(url), host=extract_host(url), page_id=payload.page_id, reason=risk, prove=url, text=text)

    async def act(self, vault_id: int, name: str, payload: BrowserAct) -> BrowserResult:
        """
        One action on the page under control.
        """

        require(Resource.TESTING, Action.EXECUTE, vault_id)
        seat = await self._seat(vault_id, name)

        if not seat.live:
            raise InvalidStateError('Open an address in this session first', details={'session': name})

        action, ref, value, key = payload.action, payload.ref, payload.value or '', payload.key

        async def risk(tab: Tab) -> Optional[Tuple[str, str]]:
            described = await tab.describe(ref) if ref is not None else {}
            words = {'fill': f'{described.get("name")}: {"(hidden)" if described.get("secret") else value[:120]}', 'select': f'{described.get("name")}: {value[:120]}', 'press': f'{key}{" in " + described["name"] if described.get("name") else ""}', 'scroll': 'down' if payload.down else 'up'}.get(action, described.get('name') or described.get('tag') or '')
            why = risk_of(described) if action == 'click' else risk_of({**described, 'submits': False, 'method': described.get('method') or 'GET'}, key) if action == 'press' else None

            return words, why or ('it asked to send what changes data' if payload.allow_changes else '')

        async def perform(tab: Tab) -> None:
            if action == 'click':
                await tab.click(ref)

            elif action == 'fill':
                await tab.fill(ref, value)

            elif action == 'select':
                await tab.select(ref, value)

            elif action == 'press':
                await tab.press(key, ref)

            elif action == 'hover':
                await tab.hover(ref)

            elif action == 'scroll':
                await tab.scroll(payload.down)

            elif action in ('back', 'forward'):
                if not await tab.history(-1 if action == 'back' else 1):
                    raise InvalidStateError(f'There is no page to go {action} to')

            elif action == 'reload':
                await tab.page.session.send('Page.reload')

            else:
                await asyncio.sleep(1.5)

        return await self._run(vault_id, seat, action, None, perform, host=None, reason=risk)

    async def read(self, vault_id: int, name: str, offset: int = 0, text: int = 8000) -> Dict[str, Any]:
        """
        What the page under control shows now.
        """

        require(Resource.TESTING, Action.READ, vault_id)
        seat = await self._seat(vault_id, name)

        if not seat.live:
            raise InvalidStateError('Open an address in this session first', details={'session': name})

        async with seat.lock:
            return await seat.tab.view(text, offset)

    async def screen(self, vault_id: int, name: str, size: Optional[Tuple[int, int, float]] = None) -> bytes:
        """
        What the session shows now, for the live view (user only). A
        browser without a window takes the view's `size`; one on the
        user's screen keeps its own.
        """

        user_only()
        seat = await self.drive.seat(vault_id, name)

        if not seat.live:
            raise InvalidStateError('This session has no page yet', details={'session': name})

        if size is not None and self.container.browser.headless and not seat.lock.locked():
            await seat.tab.fit(*size)

        return await seat.tab.picture(80)

    async def input(self, vault_id: int, name: str, payload: BrowserInput) -> None:
        """
        Pass on what the user does in the live view (user only).

        Raises:
            InvalidStateError: An agent is driving; take over first.
        """

        user_only()
        seat = await self._seat(vault_id, name)

        if not seat.live:
            raise InvalidStateError('This session has no page yet', details={'session': name})

        if seat.holder == 'agent':
            raise InvalidStateError('An agent is driving this session; take over first', details={'session': name})

        tab = seat.tab
        kind = payload.kind

        if kind in ('click', 'scroll'):
            size = await tab.page.evaluate('({w: innerWidth, h: innerHeight})')
            x, y = (payload.x or 0) * size['w'], (payload.y or 0) * size['h']

            if kind == 'click':
                await tab.page.mouse.click(x, y, delay=0.03)

            else:
                await tab.page.mouse.move(x, y)
                await tab.page.mouse.wheel(0, payload.dy)

        elif kind == 'text':
            await tab.page.keyboard.insert_text(payload.text or '')

        elif kind == 'key':
            try:
                await tab.page.keyboard.press(payload.text or '')

            except ValueError as error:
                raise InvalidValueError(str(error), details={'field': 'text'}) from error

        elif kind == 'reload':
            await tab.page.session.send('Page.reload')

        else:
            await tab.history(-1 if kind == 'back' else 1)

    async def save_account(self, vault_id: int, name: str, payload: BrowserAccountSave) -> SessionProfileRead:
        """
        Keep the session's cookies as a session account, so scans,
        Repeater and access checks can use the sign-in (user only): those
        of the open site, and of the scope or the vault's targets.
        """

        user_only()
        vault = await self.vault(vault_id)
        seat = await self._seat(vault_id, name)
        page = seat.tab.page.url if seat.live else ''
        here = extract_host(page) if page and vault.scope.allows(page) else ''

        own = await own_policy(self.session, vault, seat.visited)

        def covers(domain: str) -> bool:
            return own.allows(domain) or here == domain or here.endswith(f'.{domain}')

        cookies = [
            CookieInput(name=item['name'], value=item['value'], domain=item['domain'], path=item.get('path') or '/', host_only=not item['domain'].startswith('.'))
            for item in await self.drive.cookies(vault_id, seat)
            if covers(item['domain'].lstrip('.')) and item.get('value') is not None and ';' not in item['value']
        ][:200]

        if not cookies:
            raise InvalidStateError('This session holds no cookies of a host in scope; sign in first')

        profiles = SessionProfileService(self.session, self.bus, self.container.settings)
        profile_id = payload.profile_id or (seat.profile_id if payload.name is None else None)

        if profile_id is not None:
            saved = await profiles.update(vault_id, profile_id, SessionProfileUpdate(cookies=cookies))

        else:
            saved = await profiles.create(vault_id, SessionProfileCreate(name=payload.name or name, cookies=cookies, description='Signed in with the research browser'))

        seat.profile_id = saved.id
        await self.drive.announce(vault_id)

        return saved

    async def steps(self, vault_id: int, session: Optional[str] = None, limit: int = 60, before: Optional[int] = None) -> List[BrowserStepRead]:
        """
        Steps, newest first.
        """

        require(Resource.TESTING, Action.READ, vault_id)
        await self.vault(vault_id)
        query = select(BrowserStep).where(BrowserStep.vault_id == vault_id).order_by(BrowserStep.id.desc()).limit(limit)

        if session is not None:
            query = query.where(BrowserStep.session == session)

        if before is not None:
            query = query.where(BrowserStep.id < before)

        return [BrowserStepRead.model_validate(step) for step in (await self.session.execute(query)).scalars()]

    async def step(self, vault_id: int, step_id: int) -> BrowserStep:
        step = await self.session.get(BrowserStep, step_id)

        if step is None or step.vault_id != vault_id:
            raise NotFoundError('Browser step', step_id)

        return step

    async def step_picture(self, vault_id: int, step_id: int) -> bytes:
        step = await self.step(vault_id, step_id)
        path = self.picture_path(vault_id, step.id)

        if not step.picture or not path.is_file():
            raise NotFoundError('Picture of browser step', step_id)

        return await asyncio.to_thread(path.read_bytes)

    async def evidence(self, vault_id: int, step_id: int, payload: BrowserStepEvidence) -> BrowserEvidenceRead:
        """
        Attach a step to a finding: its picture, and its captured
        requests linked with what the step did.
        """

        require(Resource.FINDINGS, Action.UPDATE, vault_id)
        step = await self.step(vault_id, step_id)
        links = FindingRequestService(self.session, self.bus)
        await links.get(vault_id, payload.finding_id)

        did = f'{step.action} {step.target or ""}'.strip()
        said = f'Browser ({step.session}): {did}' + (f'. Code from the address ran and opened a dialog: "{step.proof}"' if step.proof else '')
        note = payload.note or said
        flows = [item['flow_id'] for item in step.requests if item.get('flow_id') and item['kind'] in LINKED_KINDS][:MAX_LINKED]
        file, picture, url, proof = None, step.picture, step.url, step.proof

        if picture:
            image = await self.step_picture(vault_id, step_id)
            host = extract_host(url or '') or 'page'
            file = await self.files.files.upload(vault_id, f'browser-{"proof" if proof else "step"}-{host.replace(":", "-")}-{step_id}.jpg', None, single(image), declared=len(image))
            await self.files.attachments.attach(vault_id, AttachmentCreate(file_id=file.id, kind='finding', object_id=payload.finding_id, note=note[:2000]))

        linked = []

        for flow_id in dict.fromkeys(flows):
            if await self.session.get(ProxyFlow, flow_id) is not None:
                await links.link(vault_id, payload.finding_id, flow_id, note[:200])
                linked.append(flow_id)

        return BrowserEvidenceRead(finding_id=payload.finding_id, file=file, linked_flow_ids=linked)

    async def prove(self, vault_id: int, finding_id: int) -> BrowserProof:
        """
        Open a finding's address in a clean session and see whether code
        from it runs. A proof is attached to the finding.
        """

        require(Resource.TESTING, Action.EXECUTE, vault_id)
        finding = await FindingRequestService(self.session, self.bus).get(vault_id, finding_id)
        url = finding.affected_url

        if not url or not url.startswith(('http://', 'https://')):
            raise InvalidStateError('This finding has no address to open', details={'finding_id': finding_id})

        vault = await self.vault(vault_id)

        if not vault.scope.allows(url):
            raise ScopeViolationError(extract_host(url), vault.name)

        name = f'{PROOF_SESSION} {finding_id}'

        try:
            result = await self.open(vault_id, name, BrowserOpen(url=url))

        finally:
            await self._quiet(self.drive.close_seat(vault_id, name))

        step = result.step

        if step.proof and (not in_agent_call() or current_principal().allows(Resource.FINDINGS, Action.UPDATE)):
            await self.evidence(vault_id, step.id, BrowserStepEvidence(finding_id=finding_id))

        if step.proof:
            message = f'Code from the address ran: it opened a dialog saying "{step.proof}"'

        elif step.dialogs:
            message = f'A dialog opened ("{step.dialogs[0]["message"][:120]}"), but its text is not from the address'

        else:
            message = step.note or 'The page opened, and nothing ran'

        return BrowserProof(proven=bool(step.proof), message=message, step=step)
