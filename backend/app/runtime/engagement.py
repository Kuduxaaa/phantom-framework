"""
Request admission under engagement rules (`docs/design/engagement-safety.md`).

Every request Phantom originates for a vault asks `admit` first: the
emergency stop, then the vault's rules (active testing, dates, windows),
then its daily budget. Admitted requests are counted per vault and
engagement day in memory, so the check costs nothing on a hot path, and
written to `engagement_usage` every few seconds and on stop. A job primes
its vault's count for today before its first request, so a restart in
the middle of a day keeps counting from where it was.
"""

import asyncio

from datetime import date, datetime, timezone
from typing import Any, Callable, Dict, Optional, Set, Tuple

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.agents.context import current_principal
from app.core.engagement import EngagementRules, Refusal, rules_from
from app.core.exceptions import EngagementRefusedError
from app.core.scope import extract_host
from app.models import AuthorizationDecision, EngagementUsage, Vault
from app.runtime.safety import EngagementHaltedError, SafetyRuntime
from app.services.agent_approvals import gate
from app.utils.logger import logger


FLUSH_SECONDS = 5.0

DECISIONS_KEPT = 50_000

PRUNE_EVERY = 500

Key = Tuple[int, date]


class EngagementRuntime:
    """
    Daily request counts and admission.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], safety: SafetyRuntime, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc), bus: Any = None, approvals: str = 'ask'):
        self._session_factory = session_factory
        self._safety = safety
        self._clock = clock
        self._counts: Dict[Key, int] = {}
        self._dirty: Set[Key] = set()
        self._task: Optional[asyncio.Task] = None
        self._recorded = 0
        self._bus = bus
        self._approvals = approvals

    def now(self) -> datetime:
        return self._clock()

    async def prime(self, vault_id: int, rules: EngagementRules) -> None:
        """
        Load the vault's count for today once, before its first request.
        """

        key = (vault_id, rules.day(self.now()))

        if key in self._counts:
            return

        async with self._session_factory() as session:
            stored = (await session.execute(select(EngagementUsage.requests).where(EngagementUsage.vault_id == vault_id, EngagementUsage.day == key[1]))).scalar_one_or_none()

        self._counts.setdefault(key, int(stored or 0))

    def used(self, vault_id: int, rules: EngagementRules) -> int:
        """
        Requests counted for the vault today.
        """

        return self._counts.get((vault_id, rules.day(self.now())), 0)

    def refusal(self, vault_id: int, rules: EngagementRules) -> Optional[Refusal]:
        """
        Why a request would be refused now, without counting it.
        """

        if self._safety.halted:
            return Refusal('halted', 'The emergency stop is on')

        return rules.refusal(self.now(), self.used(vault_id, rules))

    def admit(self, vault_id: int, rules: EngagementRules, count: int = 1) -> Optional[Refusal]:
        """
        Admit and count requests, or say why not.
        """

        refused = self.refusal(vault_id, rules)

        if refused is not None:
            return refused

        key = (vault_id, rules.day(self.now()))
        self._counts[key] = self._counts.get(key, 0) + count
        self._dirty.add(key)

        return None

    def release(self, vault_id: int, rules: EngagementRules, count: int) -> None:
        """
        Give back admitted requests that were never sent (a worker's unused
        lease).
        """

        key = (vault_id, rules.day(self.now()))

        if key in self._counts:
            self._counts[key] = max(0, self._counts[key] - count)
            self._dirty.add(key)

    def admitter(self, vault_id: int, rules: EngagementRules) -> Callable[[], Optional[str]]:
        """
        A per-request check for a running job: None to send, or the reason.
        """

        def check() -> Optional[str]:
            refused = self.admit(vault_id, rules)

            return None if refused is None else f'{refused.message}; the request was not sent'

        return check

    async def authorize(self, vault: Vault, operation: str, host: Optional[str], count: int = 0) -> EngagementRules:
        """
        Decide on an active job before it starts, and record the decision.

        Args:
            vault: The vault, scope already checked.
            operation: `scan`, `attack`, `repeater` or `replay`.
            host: Destination host.
            count: Requests the job sends at once (1 for a Repeater send
                or a replay, 0 for jobs counted request by request).

        Returns:
            The vault's rules, for the job's per-request checks.

        Raises:
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The rules refuse it now.
            ApprovalRequiredError: An agent's scan or attack waits for the
                user (`app/services/agent_approvals.py`).
        """

        rules = rules_from(vault.engagement)

        await self.prime(vault.id, rules)

        refused = self.admit(vault.id, rules, count) if count else self.refusal(vault.id, rules)

        await self.record(vault, operation, host, refused)

        if refused is None:
            await gate(self._session_factory, self._bus, self._approvals, vault.id, operation, extract_host(host) if host else None)

            return rules

        details = {'reason': refused.code, 'operation': operation, 'policy_version': vault.policy_version}

        if refused.code == 'halted':
            raise EngagementHaltedError('The emergency stop is on: no traffic is sent to targets until it is lifted', details=details)

        raise EngagementRefusedError(refused.message, details=details)

    async def record(self, vault: Vault, operation: str, host: Optional[str], refused: Optional[Refusal]) -> None:
        """
        Keep a decision, in its own transaction so a refusal is kept even
        though the request that asked fails; the newest are kept.
        """

        principal = current_principal()
        agent = principal is not None and principal.is_agent

        try:
            async with self._session_factory() as session:
                session.add(AuthorizationDecision(
                    vault_id       = vault.id,
                    actor          = 'agent' if agent else 'user',
                    agent_id       = principal.agent_id if agent else None,
                    operation      = operation,
                    host           = (extract_host(host) if host else None) or None,
                    policy_version = vault.policy_version or 1,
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
        Write changed counts; those of a vault deleted meanwhile are
        dropped.
        """

        if not self._dirty:
            return

        dirty, self._dirty = self._dirty, set()

        try:
            async with self._session_factory() as session:
                existing = set((await session.execute(select(Vault.id).where(Vault.id.in_({vault_id for vault_id, _day in dirty})))).scalars())

                for vault_id, day in dirty:
                    if vault_id not in existing:
                        self._counts.pop((vault_id, day), None)
                        continue

                    row = (await session.execute(select(EngagementUsage).where(EngagementUsage.vault_id == vault_id, EngagementUsage.day == day))).scalar_one_or_none()

                    if row is None:
                        session.add(EngagementUsage(vault_id=vault_id, day=day, requests=self._counts[(vault_id, day)]))

                    else:
                        row.requests = self._counts[(vault_id, day)]

                await session.commit()

        except Exception:
            logger.warning('Could not record engagement request counts', exc_info=True)
            await self.keep_existing(dirty)

    async def keep_existing(self, dirty: Set[Key]) -> None:
        """
        After a failed write, retry later only the counts of vaults that
        still exist; a deleted vault's counts are dropped.
        """

        try:
            async with self._session_factory() as session:
                existing = set((await session.execute(select(Vault.id).where(Vault.id.in_({vault_id for vault_id, _day in dirty})))).scalars())

        except Exception:
            self._dirty |= dirty

            return

        for key in dirty:
            if key[0] in existing:
                self._dirty.add(key)

            else:
                self._counts.pop(key, None)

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
