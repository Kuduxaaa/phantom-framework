"""
Sealing and verifying the audit trail (`app.core.audit_chain`,
`docs/reference/audit.md`).

`seal` closes the rows written since the last seal into one block.
`verify` recomputes every remaining block and the chain linking them
and reports the first one that does not match. `boundary` tells
retention how far it may delete: whole sealed blocks only, so what is
left still verifies from its anchor.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import AsyncIterator, Dict, List, Optional

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit_chain import GENESIS, block_hash, chain_hash, row_digest
from app.models import AgentAudit
from app.models.audit_seal import AuditSeal


MAX_BLOCK = 5_000


@dataclass
class Integrity:
    """
    The result of a verification.

    Attributes:
        ok: Every sealed block and link matches.
        seals: Seals checked.
        sealed_rows: Rows inside them.
        unsealed_rows: Rows written since the last seal.
        head_hash: The newest chain hash (keep it outside Phantom).
        anchor: The oldest remaining seal's previous hash.
        broken: The first seal that does not match, with the reason.
    """

    ok:            bool
    seals:         int
    sealed_rows:   int
    unsealed_rows: int
    head_hash:     str
    anchor:        str
    broken:        Optional[Dict[str, object]] = None


class AuditSeals:
    """
    The seals of the agent audit trail.
    """

    def __init__(self, session: AsyncSession):
        self.session = session

    async def last(self) -> Optional[AuditSeal]:
        return (await self.session.execute(select(AuditSeal).order_by(AuditSeal.id.desc()).limit(1))).scalar_one_or_none()

    async def rows(self, after: int, upto: Optional[int] = None, limit: Optional[int] = None) -> List[AgentAudit]:
        query = select(AgentAudit).where(AgentAudit.id > after).order_by(AgentAudit.id)

        if upto is not None:
            query = query.where(AgentAudit.id <= upto)

        if limit is not None:
            query = query.limit(limit)

        return list((await self.session.execute(query)).scalars())

    async def seal(self) -> Optional[AuditSeal]:
        """
        Seal the rows written since the last seal (up to MAX_BLOCK).

        Returns:
            The new seal, or None when there was nothing to seal.
        """

        last = await self.last()
        after = last.to_id if last is not None else 0
        rows = await self.rows(after, limit=MAX_BLOCK)

        if not rows:
            return None

        block = block_hash(rows)
        previous = last.hash if last is not None else GENESIS

        seal = AuditSeal(
            from_id    = after if last is not None else rows[0].id - 1,
            to_id      = rows[-1].id,
            rows       = len(rows),
            block_hash = block,
            prev_hash  = previous,
            hash       = chain_hash(previous, block),
        )

        self.session.add(seal)
        await self.session.commit()

        return seal

    async def verify(self) -> Integrity:
        """
        Recompute every remaining block and link.
        """

        seals = list((await self.session.execute(select(AuditSeal).order_by(AuditSeal.id))).scalars())
        sealed = 0
        previous: Optional[AuditSeal] = None

        for seal in seals:
            rows = await self.rows(seal.from_id, seal.to_id)
            reason = None

            if previous is not None and (seal.prev_hash != previous.hash or seal.from_id != previous.to_id):
                reason = 'the link to the previous seal does not match'

            elif len(rows) != seal.rows:
                reason = f'{seal.rows} rows were sealed, {len(rows)} are there now'

            elif block_hash(rows) != seal.block_hash:
                reason = 'a sealed row was changed'

            elif chain_hash(seal.prev_hash, seal.block_hash) != seal.hash:
                reason = 'the seal itself was changed'

            if reason is not None:
                return Integrity(False, len(seals), sealed, 0, seals[-1].hash, seals[0].prev_hash, {'seal': seal.id, 'from_id': seal.from_id, 'to_id': seal.to_id, 'reason': reason})

            sealed += seal.rows
            previous = seal

        after = seals[-1].to_id if seals else 0
        unsealed = int((await self.session.execute(select(func.count()).select_from(AgentAudit).where(AgentAudit.id > after))).scalar_one())
        floor = seals[0].from_id if seals else 0
        older = int((await self.session.execute(select(func.count()).select_from(AgentAudit).where(AgentAudit.id <= floor))).scalar_one()) if seals else 0

        if older:
            return Integrity(False, len(seals), sealed, unsealed, seals[-1].hash, seals[0].prev_hash, {'seal': seals[0].id, 'from_id': 0, 'to_id': seals[0].from_id, 'reason': f'{older} rows appeared before the oldest seal'})

        return Integrity(True, len(seals), sealed, unsealed, seals[-1].hash if seals else GENESIS, seals[0].prev_hash if seals else GENESIS)

    async def prune(self, keep: int, older_than: datetime) -> int:
        """
        Delete rows beyond the newest `keep`, and rows older than a time,
        in whole sealed blocks (`app.core.audit_chain`), so what is left
        still verifies.

        Returns:
            Number of rows deleted.
        """

        newest = (await self.session.execute(
            select(AgentAudit.id).order_by(AgentAudit.id.desc()).offset(keep).limit(1)
        )).scalar_one_or_none()

        condition = AgentAudit.created_at < older_than

        if newest is not None:
            condition = condition | (AgentAudit.id <= newest)

        candidate = (await self.session.execute(select(func.max(AgentAudit.id)).where(condition))).scalar_one_or_none()

        if candidate is None:
            return 0

        from app.services.agents.audit_seals import AuditSeals

        end = await AuditSeals(self.session).boundary(int(candidate))

        if end is None:
            return 0

        result = await self.session.execute(delete(AgentAudit).where(AgentAudit.id <= end))

        return int(result.rowcount or 0)

    async def boundary(self, candidate: int) -> Optional[int]:
        """
        How far retention may delete: the end of the newest sealed block
        at or before `candidate`. Those seals are removed with their rows.
        """

        await self.seal()

        end = (await self.session.execute(select(func.max(AuditSeal.to_id)).where(AuditSeal.to_id <= candidate))).scalar_one_or_none()

        if end is None:
            return None

        await self.session.execute(delete(AuditSeal).where(AuditSeal.to_id <= end))

        return int(end)

    async def export(self) -> AsyncIterator[str]:
        """
        The trail as JSON lines: every remaining seal, then every row with
        its digest, for keeping outside Phantom.
        """

        import json

        from app.core.audit_chain import FIELDS, canonical

        for seal in (await self.session.execute(select(AuditSeal).order_by(AuditSeal.id))).scalars():
            yield json.dumps({'kind': 'seal', 'id': seal.id, 'from_id': seal.from_id, 'to_id': seal.to_id, 'rows': seal.rows, 'block_hash': seal.block_hash, 'prev_hash': seal.prev_hash, 'hash': seal.hash}) + '\n'

        after = 0

        while True:
            rows = await self.rows(after, limit=1000)

            if not rows:
                break

            for row in rows:
                yield json.dumps({'kind': 'row', **{field: canonical(getattr(row, field)) for field in FIELDS}, 'digest': row_digest(row)}, default=str) + '\n'

            after = rows[-1].id
