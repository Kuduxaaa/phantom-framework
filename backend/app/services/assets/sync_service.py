"""
Sync and rebuild: the inventory derived from a workspace's research data.

A sync runs when it is asked for (REST, MCP), never on the proxy's hot
path. It reads targets, scans and findings whole (small, idempotent),
then the flows captured since the workspace's watermark, 500 per step, each
step committed with the new watermark; one call reads at most 20,000
flows and reports what is left (`pending_flows`). A rebuild removes the
derived evidence (observations and edge counts of proxy, scan, crawler,
signature, finding and target sources), reads everything again, and
marks assets with no evidence left as removed; reviews, custom fields,
annotations, imports and manual entries stay. Syncs run
one at a time.
"""

import asyncio
import time

from datetime import datetime, timezone
from typing import List, Tuple

from app.core.assets.drafts import Evidence
from app.core.assets.flow_evidence import facts_of, flow_evidence
from app.core.assets.limits import SYNC_BATCH
from app.core.assets.record_evidence import finding_evidence, scan_evidence, target_evidence
from app.core.assets.types import ReviewState, SourceKind
from app.models import Workspace
from app.repositories import rescope_assets
from app.schemas.assets import SyncResult
from app.services.assets.access import SYNCED_EVENT, AssetAccess, utc
from app.services.assets.rebuild import mark_removed, reset_derived
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter


MAX_SYNC_FLOWS = 20_000
"""
Flows one sync call reads; a rebuild reads them all.
"""

LOCK = asyncio.Lock()


READING = 2
"""
How the evidence is read. Raise it when the same records should give other
facts: the next sync then rebuilds an inventory read the earlier way.
"""


def record_items(targets: List, scans: List, findings: List) -> Tuple[List[Tuple[Source, Evidence]], List[Tuple[Source, Evidence]]]:
    """
    (target items, scan and finding items) of a workspace's records.
    """

    owned = [
        (Source(SourceKind.TARGET, str(row.id), row.id, utc(row.created_at)), target_evidence(row.id, row.identifier, row.ip_address, row.tech_stack))
        for row in targets
    ]
    others = []

    for row in scans:
        config = row.config or {}
        kind = SourceKind.CRAWLER if 'crawler' in (config.get('engines') or []) else SourceKind.SCAN
        evidence = scan_evidence(config.get('url'), row.target_id, row.pages, row.forms)
        others.append((Source(kind, str(row.id), row.id, utc(row.created_at)), evidence))

    for row in findings:
        kind = SourceKind.SIGNATURE if row.signature_id else SourceKind.FINDING
        others.append((Source(kind, str(row.id), row.id, utc(row.created_at)), finding_evidence(row.id, row.affected_url, row.identifier)))

    return owned, others


class AssetSyncService(AssetAccess):
    """
    Derive the inventory from stored research data.
    """

    async def sync(self, rebuild: bool = False) -> SyncResult:
        """
        Read what is new (or, for a rebuild, everything) into the
        inventory. Announces `assets.synced` with counts.

        Raises:
            NotFoundError: The workspace does not exist.
        """

        workspace = await self.workspace()

        async with LOCK:
            result = await self.run(workspace, rebuild)

        counts = result.model_dump(mode='json', include={'rebuild', 'flows_read', 'pending_flows', 'created', 'observed', 'relations_created', 'removed', 'restored', 'rescoped'})

        await self.announce(SYNCED_EVENT, {**counts})

        return result

    async def run(self, workspace: Workspace, rebuild: bool) -> SyncResult:
        """
        One sync under the workspace's lock.
        """

        started = time.monotonic()
        state = await self.sources.state()
        policy = workspace.scope
        rebuild = rebuild or bool(state.synced_at and (state.stats or {}).get('reading') != READING)

        if rebuild:
            await reset_derived(self.session)
            state.flow_watermark = 0

        targets = await self.sources.targets()
        scans = await self.sources.scans()
        findings = await self.sources.findings()
        owned, others = record_items(targets, scans, findings)
        accepted = AssetWriter(self.session, policy, review=ReviewState.ACCEPTED, quiet=rebuild)
        writer = AssetWriter(self.session, policy, quiet=rebuild)

        await accepted.write(owned)
        await writer.write(others)

        result = SyncResult(rebuild=rebuild, records_read={'targets': len(targets), 'scans': len(scans), 'findings': len(findings)})
        result.pruned_relations = await self.relations.forget_missing_peers()

        await self.commit()

        watermark = int(state.flow_watermark or 0)

        while rebuild or result.flows_read < MAX_SYNC_FLOWS:
            rows = await self.sources.flows_after(watermark, SYNC_BATCH)

            if not rows:
                break

            await writer.write([(Source(SourceKind.PROXY_FLOW, str(row.id), row.id, utc(row.created_at)), flow_evidence(facts_of(row))) for row in rows])

            watermark = int(rows[-1].id)
            result.flows_read += len(rows)
            state.flow_watermark = watermark

            await self.commit()

        if rebuild:
            result.removed = await mark_removed(self.session)

        result.rescoped = len(await rescope_assets(self.session, policy))

        for stats in (accepted.stats, writer.stats):
            result.created += len(stats.created_ids)
            result.observed += stats.observed
            result.relations_created += stats.relations_created
            result.restored += stats.restored
            result.skipped_limit += stats.skipped_limit

            for kind, count in stats.created.items():
                result.created_by_type[kind] = result.created_by_type.get(kind, 0) + count

        now = datetime.now(timezone.utc)
        result.flow_watermark = watermark
        result.pending_flows = await self.sources.pending_flows(watermark)
        result.duration_ms = int((time.monotonic() - started) * 1000)
        result.synced_at = now
        state.synced_at = now
        state.rebuilt_at = now if rebuild else state.rebuilt_at
        state.stats = {**result.model_dump(mode='json'), 'reading': READING}

        await self.commit()

        return result
