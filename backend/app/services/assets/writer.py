"""
The inventory writer: drafts in, deduplicated assets, observations and
history out.

Every ingestion (sync, import, manual entry, agent proposal) goes
through `AssetWriter.write`. An asset is matched on (type, canonical
key) within the workspace; a source record (`Source`) that already showed an
asset adds nothing the second time, so every ingestion is idempotent.
Proxy observations are stored up to a bound per asset; past it they
still count. The writer only flushes: the calling service commits.
"""

from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.assets.drafts import AssetDraft, Evidence, Identity
from app.core.assets.limits import MAX_ASSETS_PER_WORKSPACE, MAX_ENDPOINTS_PER_HOST, MAX_EVENTS_PER_ASSET, MAX_OBSERVATIONS_PER_SOURCE
from app.core.assets.scoring import scope_state, source_confidence
from app.core.assets.types import Actor, AssetType, EventKind, ReviewState, SourceKind
from app.core.scope import ScopePolicy
from app.models import AssetEvent, AssetObservation, ResearchAsset
from app.repositories import AssetEventRepository, AssetObservationRepository, AssetRepository
from app.services.assets.access import utc
from app.services.assets.attributes import LATEST, merge_attributes
from app.services.assets.edges import write_relations
from app.services.assets.records import Source, WriteStats, clean


class AssetWriter:
    """
    Turns drafts into rows.

    Attributes:
        resolved: Assets by identity, filled by `write`.
        fresh: Per written item, whether its source was new to an asset.
    """

    def __init__(
        self,
        session:  AsyncSession,
        policy:   ScopePolicy,
        actor:    Actor = Actor.SYSTEM,
        review:   ReviewState = ReviewState.DISCOVERED,
        quiet:    bool = False,
    ):
        self.session = session
        self.policy = policy
        self.actor = actor
        self.review = review
        self.quiet = quiet
        self.assets = AssetRepository(session)
        self.observations = AssetObservationRepository(session)
        self.resolved: Dict[Identity, ResearchAsset] = {}
        self.fresh: List[bool] = []
        self.stats = WriteStats()
        self.created: Set[int] = set()
        self.total: Optional[int] = None

    def event(self, asset: ResearchAsset, kind: EventKind, **details: Any) -> None:
        """
        Add a history entry.
        """

        self.session.add(AssetEvent(asset_id=asset.id, kind=kind.value, actor=self.actor.value, details=clean(details)))
        self.stats.touched.add(asset.id)

    async def write(self, items: List[Tuple[Source, Evidence]]) -> WriteStats:
        """
        Write evidence from source records.

        Args:
            items: (source, evidence) pairs.

        Returns:
            Cumulative stats of this writer.
        """

        firsts: Dict[Identity, Tuple[Source, AssetDraft]] = {}

        for source, evidence in items:
            for draft in evidence.assets:
                firsts.setdefault(draft.identity, (source, draft))

        self.resolved.update(await self.assets.by_identities([identity for identity in firsts if identity not in self.resolved]))
        await self.create([pair for identity, pair in firsts.items() if identity not in self.resolved])
        await self.observe_all(items)
        await write_relations(self, items)
        await self.session.flush()
        await AssetEventRepository(self.session).prune(self.stats.touched, MAX_EVENTS_PER_ASSET)

        return self.stats

    async def create(self, pairs: List[Tuple[Source, AssetDraft]]) -> None:
        """
        Create the assets not in the inventory yet, within the bounds.
        """

        if not pairs:
            return

        if self.total is None:
            self.total = await self.assets.count()

        hosts = await self.assets.endpoint_counts([draft.host for _source, draft in pairs if draft.type == AssetType.ENDPOINT and draft.host])
        fresh: List[Tuple[Source, ResearchAsset]] = []

        for source, draft in pairs:
            if self.total >= MAX_ASSETS_PER_WORKSPACE or (draft.type == AssetType.ENDPOINT and hosts.get(draft.host or '', 0) >= MAX_ENDPOINTS_PER_HOST):
                self.stats.skipped_limit += 1

                continue

            if draft.type == AssetType.ENDPOINT:
                hosts[draft.host or ''] = hosts.get(draft.host or '', 0) + 1

            asset = ResearchAsset(
                asset_type        = draft.type.value,
                key               = draft.key,
                value             = draft.value,
                host              = draft.host,
                review            = self.review.value,
                scope             = scope_state(self.policy, draft.host).value,
                active            = True,
                first_seen_at     = source.observed_at,
                last_seen_at      = source.observed_at,
                reviewed_at       = source.observed_at if self.review != ReviewState.DISCOVERED else None,
                observation_count = 0,
                confidence        = 0.0,
                sources           = {},
                attributes        = merge_attributes(draft.type, {}, draft),
                custom_fields     = {},
                origin            = source.kind.value,
                actor             = self.actor.value,
            )
            self.session.add(asset)
            self.resolved[draft.identity] = asset
            fresh.append((source, asset))
            self.total += 1

        await self.session.flush()

        for source, asset in fresh:
            self.created.add(asset.id)
            self.stats.created_ids.append(asset.id)
            self.stats.created[asset.asset_type] = self.stats.created.get(asset.asset_type, 0) + 1
            self.event(asset, EventKind.CREATED, source=source.kind.value, review=asset.review, scope=asset.scope)

    async def observe_all(self, items: List[Tuple[Source, Evidence]]) -> None:
        """
        Record each source on each asset it showed, once.
        """

        by_kind: Dict[SourceKind, Set[str]] = {}

        for source, _evidence in items:
            by_kind.setdefault(source.kind, set()).add(source.ref)

        ids = sorted({self.resolved[draft.identity].id for _source, evidence in items for draft in evidence.assets if draft.identity in self.resolved})
        seen = {kind: await self.observations.seen(ids, kind.value, refs) for kind, refs in by_kind.items()}
        stored = await self.observations.stored(ids, SourceKind.PROXY_FLOW.value) if SourceKind.PROXY_FLOW in by_kind else {}

        for source, evidence in items:
            fresh = False

            for draft in evidence.assets:
                asset = self.resolved.get(draft.identity)

                if asset is None or (asset.id, source.ref) in seen[source.kind]:
                    continue

                seen[source.kind].add((asset.id, source.ref))
                fresh = True
                self.observe(asset, draft, source)

                if source.kind != SourceKind.PROXY_FLOW or stored.get(asset.id, 0) < MAX_OBSERVATIONS_PER_SOURCE:
                    stored[asset.id] = stored.get(asset.id, 0) + 1
                    self.session.add(AssetObservation(
                        asset_id    = asset.id,
                        source_kind = source.kind.value,
                        source_ref  = source.ref,
                        source_id   = source.source_id,
                        observed_at = source.observed_at,
                        confidence  = draft.confidence,
                        details     = clean(draft.details),
                    ))

            self.fresh.append(fresh)

    def observe(self, asset: ResearchAsset, draft: AssetDraft, source: Source) -> None:
        """
        Count one new observation on an asset.
        """

        kind = source.kind.value
        sources = dict(asset.sources or {})
        entry = dict(sources.get(kind) or {'count': 0, 'confidence': 0.0})
        first_of_kind = entry['count'] == 0

        entry['count'] += 1
        entry['confidence'] = max(float(entry.get('confidence', 0.0)), draft.confidence)
        entry['last_seen'] = max(str(entry.get('last_seen') or ''), utc(source.observed_at).isoformat())
        sources[kind] = entry

        asset.sources = sources
        asset.observation_count = int(asset.observation_count or 0) + 1
        asset.confidence = source_confidence(sources)
        asset.first_seen_at = min(utc(asset.first_seen_at), utc(source.observed_at))
        asset.last_seen_at = max(utc(asset.last_seen_at), utc(source.observed_at))
        before = dict(asset.attributes or {})
        asset.attributes = merge_attributes(AssetType(asset.asset_type), before, draft)
        self.stats.observed += 1

        for field in LATEST:
            if before.get(field) and asset.attributes.get(field) != before.get(field) and asset.id not in self.created:
                self.event(asset, EventKind.CHANGED, field=field, previous=before[field], current=asset.attributes[field], source=kind)

        if not asset.active:
            asset.active = True
            self.stats.restored += 1
            self.event(asset, EventKind.RESTORED, source=kind)

        elif first_of_kind and asset.id not in self.created and not self.quiet:
            self.event(asset, EventKind.OBSERVED, source=kind)
