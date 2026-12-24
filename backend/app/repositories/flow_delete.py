"""
Deleting chosen flows of a vault's history.

Runs in the caller's transaction: the annotations of the flows go first
(`AnnotationRepository.forget`), then the flows; WebSocket summaries and
frames follow them by ON DELETE CASCADE. Attacks that were built from a
deleted flow keep their template and lose only the reference; Repeater
tabs opened from it and sends that recorded it keep their request text
and lose only the reference too. Flows linked to a finding are its
evidence and are kept until they are unlinked.
"""

from typing import List, Sequence

from sqlalchemy import delete, select, update

from app.models import AnnotationKind, Attack, ProxyFlow
from app.repositories.flow_blobs import prune_orphans
from app.repositories.flow_retention import evidence_flow
from app.repositories.annotation import AnnotationRepository
from app.repositories.base import BaseRepository
from app.repositories.repeater_tab import RepeaterTabRepository


class FlowDeleteRepository(BaseRepository[ProxyFlow]):
    """
    Data access for deleting flows by id.
    """

    model = ProxyFlow

    async def owned(self, vault_id: int, ids: Sequence[int]) -> List[int]:
        """
        The ids among `ids` that are flows of the vault.

        Args:
            vault_id: Owning vault.
            ids: Requested flow ids.

        Returns:
            Matching ids, ascending.
        """

        if not ids:
            return []

        result = await self.session.execute(
            select(ProxyFlow.id)
            .where(ProxyFlow.vault_id == vault_id, ProxyFlow.id.in_(sorted(set(ids))))
            .order_by(ProxyFlow.id)
        )

        return [int(flow_id) for flow_id in result.scalars().all()]

    async def evidence(self, ids: Sequence[int]) -> List[int]:
        """
        The ids among `ids` that are linked to a finding, ascending.
        """

        if not ids:
            return []

        result = await self.session.execute(select(ProxyFlow.id).where(ProxyFlow.id.in_(ids), evidence_flow()).order_by(ProxyFlow.id))

        return [int(flow_id) for flow_id in result.scalars().all()]

    async def delete(self, vault_id: int, ids: Sequence[int]) -> int:
        """
        Delete flows of a vault with their annotations, and clear the
        references of attacks, Repeater tabs and Repeater sends to them.

        Args:
            vault_id: Owning vault.
            ids: Flow ids known to belong to the vault.

        Returns:
            Number of deleted flows.
        """

        if not ids:
            return 0

        await AnnotationRepository(self.session).forget(AnnotationKind.FLOW, ids)

        await self.session.execute(
            update(Attack)
            .where(Attack.vault_id == vault_id, Attack.source_flow_id.in_(ids))
            .values(source_flow_id=None)
            .execution_options(synchronize_session=False)
        )

        await RepeaterTabRepository(self.session).forget_flows(vault_id, ids)

        result = await self.session.execute(
            delete(ProxyFlow)
            .where(ProxyFlow.vault_id == vault_id, ProxyFlow.id.in_(ids))
            .execution_options(synchronize_session=False)
        )

        await prune_orphans(self.session)

        return int(result.rowcount or 0)
