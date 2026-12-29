"""
The record of every read from a bug bounty platform
(`docs/guides/programs.md`): program syncs, scope refreshes and report
syncs, each with how it ended (ok, partial or failed), what it found,
the provider's error code and the values the platform sent that Phantom
does not know (a sign its API changed). The newest MAX_RUNS per account
are kept.
"""

from typing import Any, Dict, Iterable, List, Optional

from sqlalchemy import delete, select

from app.core.bounty.types import ProviderError
from app.core.clock import utc_now
from app.models import BountyAccount, BountySyncRun
from app.schemas.bounty_research import SyncRunRead
from app.services.base import BaseService
from app.services.bounty_access import user_only


MAX_RUNS = 200


class RunRecorder:
    """
    Records one read once it ended.

    Attributes:
        service: The service reading (its session and trigger).
        account: The account read with.
        kind: programs, scope or reports.
        program_id: The program of a scope refresh.
    """

    def __init__(self, service: BaseService, account: BountyAccount, kind: str, program_id: Optional[int] = None):
        self.service = service
        self.account = account
        self.kind = kind
        self.program_id = program_id
        self.started = utc_now()

    async def save(self, outcome: str, counts: Optional[Dict[str, Any]] = None, code: Optional[str] = None, error: Optional[str] = None, drift: Iterable[str] = ()) -> None:
        session = self.service.session

        session.add(BountySyncRun(
            account_id  = self.account.id,
            kind        = self.kind,
            program_id  = self.program_id,
            trigger     = getattr(self.service, 'trigger', 'user'),
            outcome     = outcome,
            counts      = counts or {},
            error_code  = code,
            error       = (error or '')[:500] or None,
            drift       = sorted(set(drift))[:50],
            started_at  = self.started,
            finished_at = utc_now(),
        ))
        await session.flush()

        stale = select(BountySyncRun.id).where(BountySyncRun.account_id == self.account.id).order_by(BountySyncRun.id.desc()).offset(MAX_RUNS)

        await session.execute(delete(BountySyncRun).where(BountySyncRun.id.in_(stale)))
        await session.commit()

    async def done(self, counts: Dict[str, Any], partial: Optional[ProviderError] = None, drift: Iterable[str] = ()) -> None:
        """
        The read ended; `partial` is the failure that cut it short.
        """

        if partial is not None:
            await self.save('partial', counts, partial.code, str(partial), drift)
        else:
            await self.save('ok', counts, drift=drift)

    async def failed(self, error: Exception) -> None:
        """
        The read failed (the error is raised on by the caller).
        """

        details = getattr(error, 'details', None) or {}

        await self.save('failed', code=details.get('code') or 'error', error=str(error))


class BountyRunService(BaseService):
    """
    Read the record of platform reads.
    """

    async def runs(self, account_id: int, limit: int = 50) -> List[SyncRunRead]:
        """
        The account's newest reads first.
        """

        user_only('Reading the sync record')

        rows = (await self.session.execute(
            select(BountySyncRun).where(BountySyncRun.account_id == account_id).order_by(BountySyncRun.id.desc()).limit(limit)
        )).scalars().all()

        return [SyncRunRead.model_validate(row) for row in rows]
