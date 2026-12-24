"""
Starting, pausing, resuming and cancelling attacks.

Every check happens here, before the runtime is told anything: the
agent policy (`intruder.agents`), the vault scope of the endpoint, the
problems and quotas of the estimate, and the number of attacks running
in the vault. The checks and the status change run under the runtime's
control lock, so two starts cannot both pass the running-attack quota.
"""

from datetime import datetime, timezone
from typing import List

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, ScopeViolationError
from app.core.intruder import Quota, blocking
from app.core.intruder.limits import MAX_RUNNING_PER_VAULT
from app.core.redaction import in_agent_call
from app.core.scope_patterns import join_port
from app.models import AttackStatus
from app.runtime.intruder import IntruderRuntime
from app.runtime.safety import refuse_if_halted
from app.schemas.intruder import AttackRead
from app.services.intruder.attack_service import AttackService
from app.services.intruder.compiler import config_of
from app.services.intruder.policy import IntruderPolicyService
from app.services.intruder.views import attack_read


class AttackControl(AttackService):
    """
    Lifecycle use cases of an attack.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: IntruderRuntime):
        super().__init__(session, bus, runtime)

        self.policy = IntruderPolicyService(session, bus)

    async def start(self, vault_id: int, attack_id: int) -> AttackRead:
        """
        Start a draft.

        Raises:
            PermissionDeniedError: An agent call in preview mode.
            InvalidStateError: Not a draft, or the vault runs too many attacks.
            ScopeViolationError: The endpoint host is out of scope.
            InvalidValueError: Problems or an exceeded quota.
        """

        return await self.run(vault_id, attack_id, [AttackStatus.DRAFT], fresh=True)

    async def resume(self, vault_id: int, attack_id: int) -> AttackRead:
        """
        Resume a paused attack where it stopped.
        """

        return await self.run(vault_id, attack_id, [AttackStatus.PAUSED], fresh=False)

    async def run(self, vault_id: int, attack_id: int, allowed: List[AttackStatus], fresh: bool) -> AttackRead:
        """
        Check and launch an attack.

        Args:
            vault_id: Owning vault.
            attack_id: Attack primary key.
            allowed: Statuses it may launch from.
            fresh: Start from the first request (start) or from
                `next_index` (resume).

        Returns:
            The running attack.
        """

        refuse_if_halted(self.runtime.safety, 'attack')

        await self.policy.require_start()
        agent = in_agent_call()

        async with self.runtime.lock:
            attack = await self.owned(vault_id, attack_id)

            if attack.status not in [status.value for status in allowed]:
                verb = 'start' if fresh else 'resume'
                raise InvalidStateError(f'A {attack.status} attack cannot {verb}', details={'status': attack.status})

            vault = await self.vaults.get(vault_id)

            if not vault.scope.covers_host(join_port(attack.host, attack.port)):
                raise ScopeViolationError(attack.host, vault.name)

            compiled = await self.compiler.compile(vault_id, config_of(attack))
            total = compiled.total
            problems = blocking(compiled.plan, total, Quota.for_actor(agent))

            if problems:
                raise InvalidValueError(problems[0], details={'problems': problems, 'total': total})

            if await self.attacks.running_in_vault(vault_id) >= MAX_RUNNING_PER_VAULT:
                raise InvalidStateError(
                    f'A workspace may run at most {MAX_RUNNING_PER_VAULT} attacks at once; pause or cancel one first',
                    details = {'limit': MAX_RUNNING_PER_VAULT},
                )

            if self.runtime.engagement is not None:
                await self.runtime.engagement.authorize(vault, 'attack', attack.host)

            values = {'total': total, 'error': None, 'finished_at': None}

            if fresh:
                values.update(sent=0, errors=0, matched=0, next_index=0, started_at=datetime.now(timezone.utc))

            attack = await self.attacks.update(attack, {**values, 'status': AttackStatus.RUNNING.value})
            await self.commit()

            self.runtime.launch(attack.id, agent or attack.actor == 'agent')

        await self.changed('started' if fresh else 'resumed', attack)

        return attack_read(attack, self.runtime.live(attack.id))

    async def pause(self, vault_id: int, attack_id: int) -> AttackRead:
        """
        Stop issuing requests at once; requests in flight finish.

        Raises:
            InvalidStateError: The attack is not running.
        """

        return await self.halt(vault_id, attack_id, AttackStatus.PAUSED, [AttackStatus.RUNNING])

    async def cancel(self, vault_id: int, attack_id: int) -> AttackRead:
        """
        End a running or paused attack; its results are kept.

        Raises:
            InvalidStateError: The attack is neither running nor paused.
        """

        return await self.halt(vault_id, attack_id, AttackStatus.CANCELLED, [AttackStatus.RUNNING, AttackStatus.PAUSED])

    async def halt(self, vault_id: int, attack_id: int, status: AttackStatus, allowed: List[AttackStatus]) -> AttackRead:
        """
        Pause or cancel.
        """

        async with self.runtime.lock:
            attack = await self.owned(vault_id, attack_id)

            if attack.status not in [item.value for item in allowed]:
                raise InvalidStateError(f'A {attack.status} attack cannot be {status.value}', details={'status': attack.status})

            values = {'status': status.value}

            if status == AttackStatus.CANCELLED:
                values['finished_at'] = datetime.now(timezone.utc)

            attack = await self.attacks.update(attack, values)
            await self.commit()

            if status == AttackStatus.CANCELLED:
                self.runtime.cancel(attack.id)

            else:
                self.runtime.pause(attack.id)

        await self.changed(status.value, attack)

        return attack_read(attack, self.runtime.live(attack.id))

