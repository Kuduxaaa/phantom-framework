"""
Managing private execution environments
(`docs/guides/execution-environments.md`): the user approves an
environment for chosen vaults and networks, gets its token once, can
rotate or disable it, and removes it. A worker presents the token to
take work; a disabled environment or an unknown token gets nothing.
"""

from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.environments import PREFIX, new_token, parse_networks, token_hash
from app.core.exceptions import InvalidValueError, NotFoundError, PermissionDeniedError
from app.models import ExecutionEnvironment, Scan, ScanStatus, Vault
from app.schemas.execution_environment import EnvironmentCreate, EnvironmentRead, EnvironmentSecret, EnvironmentUpdate


def read(row: ExecutionEnvironment, queued: int = 0, running: int = 0) -> EnvironmentRead:
    return EnvironmentRead(
        id=row.id, name=row.name, token_prefix=row.token_prefix, vault_ids=list(row.vault_ids or []), networks=list(row.networks or []),
        enabled=bool(row.enabled), last_seen_at=row.last_seen_at, created_at=row.created_at, queued=queued, running=running,
    )


class ExecutionEnvironments:
    """
    The user's side of execution environments.
    """

    def __init__(self, session: AsyncSession, running: Optional[Dict[int, int]] = None):
        self.session = session
        self.running = running or {}

    async def get(self, environment_id: int) -> ExecutionEnvironment:
        row = await self.session.get(ExecutionEnvironment, environment_id)

        if row is None:
            raise NotFoundError('Execution environment', environment_id)

        return row

    async def checked_vaults(self, vault_ids: List[int]) -> List[int]:
        wanted = sorted(set(vault_ids))
        found = set((await self.session.execute(select(Vault.id).where(Vault.id.in_(wanted)))).scalars())

        if len(found) != len(wanted):
            raise InvalidValueError('One of the workspaces does not exist', details={'field': 'vault_ids'})

        return wanted

    @staticmethod
    def checked_networks(networks: List[str]) -> List[str]:
        try:
            return parse_networks(networks)

        except ValueError as error:
            raise InvalidValueError(str(error), details={'field': 'networks'}) from error

    async def queued(self) -> Dict[int, int]:
        rows = await self.session.execute(
            select(Scan.environment_id, func.count()).where(Scan.environment_id.is_not(None), Scan.status == ScanStatus.QUEUED).group_by(Scan.environment_id)
        )

        return {environment_id: count for environment_id, count in rows.all()}

    async def list(self) -> List[EnvironmentRead]:
        waiting = await self.queued()
        rows = (await self.session.execute(select(ExecutionEnvironment).order_by(ExecutionEnvironment.name, ExecutionEnvironment.id))).scalars()

        return [read(row, waiting.get(row.id, 0), self.running.get(row.id, 0)) for row in rows]

    async def create(self, payload: EnvironmentCreate) -> EnvironmentSecret:
        token = new_token()
        row = ExecutionEnvironment(
            name         = payload.name.strip(),
            token_hash   = token_hash(token),
            token_prefix = token[:len(PREFIX) + 6],
            vault_ids    = await self.checked_vaults(payload.vault_ids),
            networks     = self.checked_networks(payload.networks),
            enabled      = True,
        )

        self.session.add(row)
        await self.session.commit()
        await self.session.refresh(row)

        return EnvironmentSecret(environment=read(row), token=token)

    async def update(self, environment_id: int, payload: EnvironmentUpdate) -> EnvironmentRead:
        row = await self.get(environment_id)

        if payload.name is not None:
            row.name = payload.name.strip()

        if payload.vault_ids is not None:
            row.vault_ids = await self.checked_vaults(payload.vault_ids)

        if payload.networks is not None:
            row.networks = self.checked_networks(payload.networks)

        if payload.enabled is not None:
            row.enabled = payload.enabled

        await self.session.commit()
        await self.session.refresh(row)

        return read(row, (await self.queued()).get(row.id, 0), self.running.get(row.id, 0))

    async def rotate(self, environment_id: int) -> EnvironmentSecret:
        """
        A new token; the old one stops working at once.
        """

        row = await self.get(environment_id)
        token = new_token()
        row.token_hash = token_hash(token)
        row.token_prefix = token[:len(PREFIX) + 6]

        await self.session.commit()
        await self.session.refresh(row)

        return EnvironmentSecret(environment=read(row), token=token)

    async def remove(self, environment_id: int) -> None:
        """
        Remove an environment; its queued scans are cancelled.
        """

        row = await self.get(environment_id)

        for scan in (await self.session.execute(select(Scan).where(Scan.environment_id == row.id, Scan.status == ScanStatus.QUEUED))).scalars():
            scan.cancel()

        await self.session.delete(row)
        await self.session.commit()


async def environment_of(session: AsyncSession, authorization: Optional[str]) -> ExecutionEnvironment:
    """
    The enabled environment a worker's bearer token names.

    Raises:
        PermissionDeniedError: Missing, unknown or disabled.
    """

    token = (authorization or '')[7:].strip() if (authorization or '').lower().startswith('bearer ') else ''

    if not token.startswith(PREFIX):
        raise PermissionDeniedError('A worker needs its execution environment token')

    row = (await session.execute(select(ExecutionEnvironment).where(ExecutionEnvironment.token_hash == token_hash(token)))).scalar_one_or_none()

    if row is None or not row.enabled:
        raise PermissionDeniedError('This execution environment is unknown or disabled')

    row.last_seen_at = datetime.now(timezone.utc)
    await session.commit()

    return row
