"""
Request admission under engagement rules (`docs/design/engagement-safety.md`).

Every request Phantom originates for a workspace asks `admit` first: the
emergency stop, then the workspace's rules (active testing, dates, windows),
then its daily budget. Admitted requests are counted per engagement day
in memory, so the check costs nothing on a hot path, and
written to `engagement_usage` every few seconds and on stop. A job primes
its workspace's count for today before its first request, so a restart in
the middle of a day keeps counting from where it was.
"""

import asyncio

from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from typing import Any, AsyncIterator, Callable, Dict, NoReturn, Optional, Set

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.agents.context import current_principal
from app.core.engagement import EngagementRules, Refusal, rules_from
from app.core.exceptions import ApprovalRequiredError, EngagementRefusedError, ScopeViolationError
from app.core.scope import DEFAULT_PORTS, ScopePolicy, extract_host, extract_port
from app.core.scope_patterns import join_port
from app.models import AuthorizationDecision, EngagementUsage, Target, TargetStatus, Workspace
from app.runtime.safety import EngagementHaltedError, SafetyRuntime
from app.services.agent_approvals import gate
from app.utils.logger import logger


FLUSH_SECONDS = 5.0

DECISIONS_KEPT = 50_000

PRUNE_EVERY = 500


def destination(address: Optional[str]) -> Optional[str]:
    """
    What the decision log calls an address: its host, with the port unless
    it is a web default.
    """

    host = extract_host(address) if address else None

    if not host:
        return None

    port = extract_port(address)

    return join_port(host, None if port in DEFAULT_PORTS.values() else port)


@asynccontextmanager
async def scope_checked(engagement: Optional['EngagementRuntime'], workspace: Workspace, operation: str, address: str) -> AsyncIterator[None]:
    """
    Around the scope checks of active work: a refusal joins the decision
    log, next to those of the engagement rules, and is raised on.
    """

    try:
        yield

    except ScopeViolationError as error:
        if engagement is not None:
            await engagement.record(workspace, operation, address, Refusal(error.code, error.message))

        raise


class EngagementRuntime:
    """
    Daily request counts and admission.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], safety: SafetyRuntime, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), bus: Any = None, approvals: str = 'ask'):
        self._session_factory = session_factory
        self._safety = safety
        self._clock = clock
        self._counts: Dict[date, int] = {}
        self._dirty: Set[date] = set()
        self._task: Optional[asyncio.Task] = None
        self._recorded = 0
        self._rules: Optional[EngagementRules] = None
        self._bus = bus
        self._approvals = approvals

    def now(self) -> datetime:
        return self._clock()

    async def prime(self, rules: EngagementRules) -> None:
        """
        Take the workspace's rules as the current ones, for the jobs that
        are already running too, and load today's count once, before its
        first request.
        """

        self._rules = rules

        key = rules.day(self.now())

        if key in self._counts:
            return

        async with self._session_factory() as session:
            stored = (await session.execute(select(EngagementUsage.requests).where(EngagementUsage.day == key))).scalar_one_or_none()

        self._counts.setdefault(key, int(stored or 0))

    def used(self, rules: EngagementRules) -> int:
        """
        Requests counted for the workspace today.
        """

        return self._counts.get(rules.day(self.now()), 0)

    def refusal(self, rules: EngagementRules) -> Optional[Refusal]:
        """
        Why a request would be refused now, without counting it.
        """

        if self._safety.halted:
            return Refusal('halted', 'The emergency stop is on')

        return rules.refusal(self.now(), self.used(rules))

    def admit(self, rules: EngagementRules, count: int = 1) -> Optional[Refusal]:
        """
        Admit and count requests, or say why not.
        """

        refused = self.refusal(rules)

        if refused is not None:
            return refused

        key = rules.day(self.now())
        self._counts[key] = self._counts.get(key, 0) + count
        self._dirty.add(key)

        return None

    def release(self, rules: EngagementRules, count: int) -> None:
        """
        Give back admitted requests that were never sent (a worker's unused
        lease).
        """

        key = rules.day(self.now())

        if key in self._counts:
            self._counts[key] = max(0, self._counts[key] - count)
            self._dirty.add(key)

    def admitter(self, rules: EngagementRules) -> Callable[[], Optional[str]]:
        """
        A per-request check for a running job: None to send, or the
        reason. It follows the rules as they change, so turning active
        testing off or lowering the budget reaches work that is under way.
        """

        def check() -> Optional[str]:
            refused = self.admit(self._rules or rules)

            return None if refused is None else refused.message

        return check

    async def authorize(self, workspace: Workspace, operation: str, host: Optional[str], count: int = 0) -> EngagementRules:
        """
        Decide on an active job before it starts, and record the decision.

        Args:
            workspace: The workspace, scope already checked.
            operation: `scan`, `attack`, `repeater` or `replay`.
            host: Destination host.
            count: Requests the job sends at once (1 for a Repeater send
                or a replay, 0 for jobs counted request by request).

        Returns:
            The workspace's rules, for the job's per-request checks.

        Raises:
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The rules refuse it now.
            ApprovalRequiredError: An agent's scan or attack waits for the
                user (`app/services/agent_approvals.py`).
        """

        rules = rules_from(workspace.engagement)

        await self.prime(rules)

        refused = self.admit(rules, count) if count else self.refusal(rules)

        if refused is None:
            try:
                await self.named(workspace, host)
                await gate(self._session_factory, self._bus, self._approvals, operation, extract_host(host) if host else None)

            except ApprovalRequiredError:
                self.release(rules, count)
                await self.record(workspace, operation, host, Refusal('approval_required', 'Waits for the user to approve it'))

                raise

            await self.record(workspace, operation, host, None)

            return rules

        await self._refuse(workspace, operation, host, refused)

    async def named(self, workspace: Workspace, host: Optional[str]) -> None:
        """
        Hold an agent to the hosts the user named while the scope is off.

        With the scope off every host is allowed, which is the user's own
        choice for their own requests. An agent's request then goes only
        to a target of the workspace; any other host waits for the user
        like a scan does (`app/services/agent_approvals.py`), and an
        approved host becomes a target.

        Args:
            workspace: The workspace.
            host: Destination host or URL.

        Raises:
            ApprovalRequiredError: The host is not a target and the user
                has not approved it.
        """

        principal = current_principal()
        name = extract_host(host) if host else None

        if workspace.scope_enabled or principal is None or not principal.is_agent or not name:
            return

        async with self._session_factory() as session:
            targets = (await session.execute(select(Target.identifier).where(Target.status != TargetStatus.BLACKLISTED))).scalars().all()

        if ScopePolicy(include=tuple(item.lower() for item in targets if item)).covers_host(name):
            return

        await gate(self._session_factory, self._bus, self._approvals, 'host', name)

    async def precheck(self, workspace: Workspace, operation: str, host: Optional[str]) -> None:
        """
        Refuse a job that `authorize` would refuse, before anything is
        started for it. Counts and records nothing when it may go on.

        Raises:
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The rules refuse it now.
        """

        rules = rules_from(workspace.engagement)

        await self.prime(rules)

        refused = self.refusal(rules)

        if refused is not None:
            await self._refuse(workspace, operation, host, refused)

    async def _refuse(self, workspace: Workspace, operation: str, host: Optional[str], refused: Refusal) -> NoReturn:
        """
        Record a refusal and raise it.
        """

        await self.record(workspace, operation, host, refused)

        details = {'reason': refused.code, 'operation': operation, 'policy_version': workspace.policy_version}

        if refused.code == 'halted':
            raise EngagementHaltedError('The emergency stop is on: no traffic is sent to targets until it is lifted', details=details)

        raise EngagementRefusedError(refused.message, details=details)

    async def record(self, workspace: Workspace, operation: str, host: Optional[str], refused: Optional[Refusal]) -> None:
        """
        Keep a decision, in its own transaction so a refusal is kept even
        though the request that asked fails; the newest are kept.
        """

        principal = current_principal()
        agent = principal is not None and principal.is_agent

        try:
            async with self._session_factory() as session:
                session.add(AuthorizationDecision(
                    actor          = 'agent' if agent else 'user',
                    agent_id       = principal.agent_id if agent else None,
                    operation      = operation,
                    host           = destination(host),
                    policy_version = workspace.policy_version or 1,
                    outcome        = 'refused' if refused else 'allowed',
                    reason         = refused.code if refused else None,
                    message        = refused.message[:255] if refused else None,
                ))

                self._recorded += 1

                if self._recorded % PRUNE_EVERY == 0:
                    newest = (await session.execute(select(AuthorizationDecision.id).order_by(AuthorizationDecision.id.desc()).offset(DECISIONS_KEPT).limit(1))).scalar_one_or_none()

                    if newest is not None:
                        await session.execute(delete(AuthorizationDecision).where(AuthorizationDecision.id <= newest))

                await session.commit()

        except Exception:
            logger.warning('Could not record an authorization decision', exc_info=True)

    async def flush(self) -> None:
        """
        Write changed counts; after a failed write they are tried again
        later.
        """

        if not self._dirty:
            return

        dirty, self._dirty = self._dirty, set()

        try:
            async with self._session_factory() as session:
                for day in dirty:
                    row = (await session.execute(select(EngagementUsage).where(EngagementUsage.day == day))).scalar_one_or_none()

                    if row is None:
                        session.add(EngagementUsage(day=day, requests=self._counts[day]))

                    else:
                        row.requests = self._counts[day]

                await session.commit()

        except Exception:
            logger.warning('Could not record engagement request counts', exc_info=True)
            self._dirty |= dirty

    async def start(self) -> None:
        self._task = asyncio.get_running_loop().create_task(self._flush_forever())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

        await self.flush()

    async def _flush_forever(self) -> None:
        while True:
            await asyncio.sleep(FLUSH_SECONDS)
            await self.flush()
