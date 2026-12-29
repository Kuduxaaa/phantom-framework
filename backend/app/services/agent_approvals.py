"""
Human approval before an agent starts active testing
(`docs/guides/agent-approvals.md`).

With approvals on (`agents.approvals` is `ask`, the default), an agent
that starts a scan or an Intruder attack is refused with
`approval_required` and a request is kept for the user, with a
notification. The user approves or denies it in Settings > Privacy. An
approval lets the same agent token start the same operation against the
same host in the same workspace once, within `USE_WITHIN` of approving; a
pending request lapses after `PENDING_FOR`. A call the user already
approved in the agent's conversation, or one from a conversation that
runs without asking, does not ask a second time. The user's own actions never
ask, and only the user can decide a request or change the setting.

While the workspace scope is off, an agent's request to a host that is not
one of the workspace's targets asks the same way (operation `host`,
`app/runtime/engagement.py`). Approving it adds the host as a target, so
the agent's later requests to it go on without asking.
"""

from datetime import datetime, timedelta, timezone
from typing import Any, List, Optional, Tuple

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.agents.context import current_principal, in_agent_call
from app.core.exceptions import ApprovalRequiredError, ConflictError, InvalidStateError, InvalidValueError, NotFoundError, PermissionDeniedError, ScopeViolationError
from app.models.testing_approval import TestingApproval
from app.schemas.agent_approval import AgentApprovalRead, ApprovalMode
from app.services.base import BaseService
from app.services.notifications import notify
from app.services.setting_service import SettingService


SETTING = 'agents.approvals'

OPERATIONS = frozenset({'scan', 'attack', 'browser', 'host'})

VERBS = {'scan': 'scan', 'attack': 'run an Intruder attack against', 'browser': 'change something on', 'host': 'send requests to'}

WAITING = {
    'browser': 'This step needs',
    'host':    'The scope is off and this host is not a target of the workspace, so sending to it needs',
}

PENDING_FOR = timedelta(hours=24)

USE_WITHIN = timedelta(hours=1)

EVENT = 'agent_approval.updated'


def now() -> datetime:
    return datetime.now(timezone.utc)


async def stored_mode(session: AsyncSession, default: str) -> str:
    """
    The saved mode, or the installation default; anything unknown reads
    as `ask`, the safer mode.
    """

    value = await SettingService(session, None).get(SETTING, default)

    return value if value in ('ask', 'allowed') else 'ask'


async def spend(session: AsyncSession, same: Tuple[Any, ...], moment: datetime) -> bool:
    """
    Use up the oldest usable approval of an operation. One conditional
    update decides it, so of two calls that arrive together only one gets
    through on a single approval.

    Args:
        session: Database session.
        same: Conditions naming the agent, operation and host.
        moment: Now.

    Returns:
        Whether there was one to use.
    """

    oldest = select(TestingApproval.id).where(*same, TestingApproval.status == 'approved', TestingApproval.decided_at >= moment - USE_WITHIN).order_by(TestingApproval.id).limit(1)
    spent = await session.execute(
        update(TestingApproval)
        .where(TestingApproval.id == oldest.scalar_subquery(), TestingApproval.status == 'approved')
        .values(status='used', used_at=moment)
        .execution_options(synchronize_session=False)
    )
    await session.commit()

    return bool(spent.rowcount)


async def gate(session_factory: async_sessionmaker[AsyncSession], bus: Any, default: str, operation: str, host: Optional[str], detail: Optional[str] = None) -> None:
    """
    Let an agent's active operation through when it needs no approval or
    holds an unused one (which is spent); otherwise keep a request and
    refuse. `detail` says what exactly is asked (a browser step); an
    approval covers that and nothing else.

    Raises:
        ApprovalRequiredError: The user has not approved it yet.
    """

    principal = current_principal()

    if principal is None or not principal.is_agent or principal.cleared or operation not in OPERATIONS:
        return

    host = (host or '').lower()[:255]
    moment = now()

    async with session_factory() as session:
        if await stored_mode(session, default) == 'allowed':
            return

        token = TestingApproval.token_id.is_(None) if principal.token_id is None else TestingApproval.token_id == principal.token_id
        same = (TestingApproval.operation == operation, TestingApproval.host == host, token)

        if detail is not None:
            detail = detail[:300]
            same = (*same, TestingApproval.detail == detail)

        if await spend(session, same, moment):
            return

        if principal.prompted:
            raise ApprovalRequiredError(f'The user has to approve this first: {detail or operation}', details={'operation': operation, 'host': host, 'detail': detail})

        pending = (await session.execute(
            select(TestingApproval).where(*same, TestingApproval.status == 'pending', TestingApproval.expires_at > moment).order_by(TestingApproval.id.desc()).limit(1)
        )).scalar_one_or_none()

        if pending is None:
            label = principal.token_label or (f'agent {principal.agent_id}' if principal.agent_id else 'an agent')
            pending = TestingApproval(
                operation   = operation,
                host        = host,
                detail      = detail,
                token_id    = principal.token_id,
                agent_id    = principal.agent_id,
                agent_label = label[:120],
                status      = 'pending',
                created_at  = moment,
                expires_at  = moment + PENDING_FOR,
            )
            session.add(pending)
            await session.commit()

            await notify(session, bus, 'agent_approval', f'An agent asks to {VERBS[operation]} {host}', f'{f"{detail}. " if detail else ""}{label} is waiting for your approval in Settings > Privacy.', '/settings?section=privacy', f'agent_approval:{pending.id}')

            if bus is not None:
                await bus.emit(EVENT, {'id': pending.id, 'status': 'pending'})

        raise ApprovalRequiredError(
            f"{WAITING.get(operation, f'Starting this {operation} needs')} the user's approval; the request is waiting in Settings > Privacy. Try again once it is approved.",
            details = {'approval_id': pending.id, 'operation': operation, 'host': host, 'status': 'pending'},
        )


def user_only(action: str) -> None:
    """
    Refuse an agent call.

    Raises:
        PermissionDeniedError: The call comes from an agent.
    """

    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user', details={'action': action})


class AgentApprovalService(BaseService):
    """
    The user's side: the mode and the requests.
    """

    def __init__(self, session: AsyncSession, bus: Any, default: str = 'ask'):
        super().__init__(session, bus)
        self.default = default

    async def mode(self) -> ApprovalMode:
        return ApprovalMode(mode=await stored_mode(self.session, self.default))

    async def set_mode(self, payload: ApprovalMode) -> ApprovalMode:
        """
        Change the mode (user only).
        """

        user_only('Changing agent approvals')
        await SettingService(self.session, self.bus).set(SETTING, payload.mode)

        return payload

    async def expire(self) -> None:
        """
        Mark lapsed pending requests expired.
        """

        await self.session.execute(update(TestingApproval).where(TestingApproval.status == 'pending', TestingApproval.expires_at <= now()).values(status='expired'))
        await self.session.commit()

    async def list(self, status: Optional[str] = None, limit: int = 100) -> List[AgentApprovalRead]:
        await self.expire()

        query = select(TestingApproval).order_by(TestingApproval.id.desc()).limit(limit)

        if status:
            query = query.where(TestingApproval.status == status)

        return [AgentApprovalRead.model_validate(row) for row in (await self.session.execute(query)).scalars()]

    async def name_target(self, host: str) -> None:
        """
        Add an approved host to the workspace's targets; one that is a
        target already, or that the scope (turned on since) leaves out, is
        left as it is.
        """

        from app.schemas.target import TargetCreate
        from app.services.target_service import TargetService

        try:
            await TargetService(self.session, self.bus).create(TargetCreate(identifier=host))

        except (ConflictError, InvalidValueError, ScopeViolationError):
            pass

    async def decide(self, approval_id: int, approve: bool) -> AgentApprovalRead:
        """
        Approve or deny a pending request (user only).

        Raises:
            NotFoundError: No such request.
            InvalidStateError: It is no longer pending.
        """

        user_only('Approving agent testing')
        await self.expire()

        row = await self.session.get(TestingApproval, approval_id)

        if row is None:
            raise NotFoundError('Approval', approval_id)

        if row.status != 'pending':
            raise InvalidStateError(f'This request is {row.status}', details={'status': row.status})

        row.status, row.decided_at = ('approved' if approve else 'denied'), now()

        await self.session.commit()

        if approve and row.operation == 'host':
            await self.name_target(row.host)

        if self.bus is not None:
            await self.bus.emit(EVENT, {'id': row.id, 'status': row.status})

        return AgentApprovalRead.model_validate(row)
