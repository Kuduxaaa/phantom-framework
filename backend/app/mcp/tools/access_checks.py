"""
Access-check tools (`docs/guides/access-check.md`): run a broken-access
check over chosen requests and read the matrix of who got the owner's
data.

An agent runs a check within the same scope, engagement rules and
emergency stop as the user, and reads its results redacted by the MCP
policy. Including methods that change data needs the user's
active-testing choice and is refused for an agent, exactly like unsafe
testing elsewhere. Creating or changing accounts stays with the user.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.access.limits import MAX_FLOWS
from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import FlowId
from app.schemas.access_checks import AccessCheckCreate, AccessFindingCreate, AccessSelection


CheckId = Annotated[int, Field(description='Access-check id within the workspace (from access_check_list).')]


def row_result(row: Dict[str, Any], disclosure) -> Dict[str, Any]:
    """
    A row with its method, path and account verdicts, path redacted by
    the policy.
    """

    from app.core.redaction import redact_url

    return {
        'id':         row['id'],
        'method':     row['method'],
        'path':       row['path'] if disclosure.reveal else redact_url(row['path']),
        'host':       row['host'],
        'state':      row['state'],
        'owner':      row['owner'],
        'score':      row['score'],
        'change':     row.get('change'),
        'finding_id': row.get('finding_id'),
        'cells':      {key: {'verdict': cell['verdict'], 'status': cell.get('status'), 'reason': cell.get('reason'), 'similarity': cell.get('similarity')} for key, cell in row['cells'].items()},
    }


def check_result(check, disclosure) -> Dict[str, Any]:
    """
    A check with its rows, those that matter first, redacted.
    """

    record = check.model_dump(mode='json')
    rows = record.pop('rows', [])

    return {
        **record,
        'rows': [row_result(row, disclosure) for row in rows],
        **disclosure.marker,
    }


def register(toolkit: Toolkit) -> None:
    """
    Register the access-check tools.
    """

    @toolkit.tool('access_check_preview', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def access_check_preview(
        flow_ids: Annotated[List[FlowId], Field(min_length=1, max_length=MAX_FLOWS, description='Requests from history to check.')],
        unsafe:   Annotated[bool, Field(description='Include requests that change data (POST/PUT/PATCH/DELETE).')] = False,
    ) -> Dict[str, Any]:
        """
        What a selection comes to before anything is sent.

        Returns:
            {requests, changing, capped, hosts, out_of_scope, skipped,
            owners, unknown, label}.
        """

        async with toolkit.services() as services:
            return (await services.access.preview(AccessSelection(flow_ids=flow_ids, unsafe=unsafe))).model_dump(mode='json')

    @toolkit.tool('access_check_run', requires=(Resource.TESTING, Action.EXECUTE), open_world=True)
    async def access_check_run(
        flow_ids:    Annotated[List[FlowId], Field(min_length=1, max_length=MAX_FLOWS, description='Requests from history to check.')],
        name:        Annotated[Optional[str], Field(description='Check name.', max_length=200)] = None,
        profile_ids: Annotated[Optional[List[int]], Field(description='Saved accounts to send as (every one when omitted); signed out is always included. Accounts are added by the user in Proxy > Access check; you cannot create them.')] = None,
        owner:       Annotated[Optional[str], Field(description='Account key the requests were captured with, for ones that do not show it (e.g. "p3").')] = None,
        trusted:     Annotated[Optional[List[str]], Field(description='Account keys allowed to see everything (an administrator); what they get is never reported.')] = None,
    ) -> Dict[str, Any]:
        """
        Run an access check over the requests, each sent as every account and signed out.

        Saved accounts are the user's to add in Proxy > Access check: you
        cannot create them, as their credentials are hidden from you. For a
        cross-user authorization matrix, ask the user to add the identities
        there first, then run; without any, only signed out is compared.

        Only safe methods (GET, HEAD) are sent. Each request is checked
        against the scope, the engagement rules and the emergency stop
        before it goes, like every active tool. To test a state-changing
        request (POST/PUT/PATCH/DELETE) as a given account, replay it with
        flow_replay and from_flow_id (the captured session is restored, so
        you never handle the token) and compare the answers yourself.
        Follow this with access_check_get.

        Returns:
            The running check with its rows.
        """

        payload = AccessCheckCreate(flow_ids=flow_ids, unsafe=False, name=name, profile_ids=profile_ids, owner=owner, trusted=trusted or [])
        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            check = await services.access.create(payload)

        return check_result(check, disclosure)

    @toolkit.tool('access_check_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def access_check_list() -> Dict[str, Any]:
        """
        The workspace's access checks, newest first (without rows).

        Returns:
            {checks: [{id, name, status, counts, total, sent, ...}]}.
        """

        async with toolkit.services() as services:
            rows = await services.access.list()

        return {'checks': [row.model_dump(mode='json') for row in rows]}

    @toolkit.tool('access_check_get', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def access_check_get(check_id: CheckId) -> Dict[str, Any]:
        """
        One access check with its rows, the ones that got the owner's data first.

        Each row gives method, path, its state (exposed, open, generic,
        unclear, protected, public, expected) and a cell per account with
        its verdict (same, different, refused, failed). Account keys are
        "signed_out" and "p<id>".

        Returns:
            The check with its rows and account list (redacted by policy).
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            check = await services.access.get(check_id)

        return check_result(check, disclosure)

    @toolkit.tool('access_check_cancel', requires=(Resource.TESTING, Action.EXECUTE), destructive=True)
    async def access_check_cancel(check_id: CheckId) -> Dict[str, Any]:
        """
        Stop a running access check; the rows it already has are kept.

        Returns:
            The check summary.
        """

        async with toolkit.services() as services:
            return (await services.access.cancel(check_id)).model_dump(mode='json')

    @toolkit.tool('access_check_finding', requires=(Resource.FINDINGS, Action.CREATE))
    async def access_check_finding(
        check_id: CheckId,
        row_id:   Annotated[int, Field(ge=1, description='Row id (from access_check_get).')],
        account:  Annotated[Optional[str], Field(description='Account key the finding is about; the first that got the owner\'s data when omitted.')] = None,
    ) -> Dict[str, Any]:
        """
        Record a finding from a row, with the owner's request and the account's request as evidence.

        Fails with "invalid_value" when no account received the owner's
        data for that request.

        Returns:
            {finding_id, title, row}.
        """

        async with toolkit.services() as services:
            return (await services.access.record_finding(check_id, row_id, AccessFindingCreate(account=account))).model_dump(mode='json')
