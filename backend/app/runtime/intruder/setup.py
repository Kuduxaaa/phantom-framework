"""
What a run needs before its first request, read in one unit of work:
the attack and its compiled plan with set sizes, the vault scope, the
upstream TLS policy, the capture body limit, and the indexes from the
resume point on that already have a result (a run interrupted by a
crash may have stored a few results past its resume point; they are
skipped, never sent twice).
"""

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Optional

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus
from app.core.intruder import AttackPlan, build_plan
from app.core.intruder.limits import MAX_CONCURRENCY
from app.core.engagement import EngagementRules, rules_from
from app.core.scope import ScopePolicy
from app.core.tls import UpstreamTLSPolicy
from app.models import AttackStatus
from app.repositories import AttackRepository, AttackResultRepository, PayloadCollectionRepository, VaultRepository
from app.services.capture import CaptureService
from app.services.upstream_tls_service import UpstreamTLSService


SKIP_WINDOW = 100_000
"""
Most stored indexes past the resume point a run reads to skip.
"""


@dataclass(frozen=True)
class RunSetup:
    """
    The inputs of one run.

    Attributes:
        attack: {id, vault_id, actor, total, sent, errors, matched}.
        plan: Compiled attack.
        counts: Size of each set.
        start: First request index.
        done: Indexes from `start` on that already have a result.
        scope: Vault scope.
        rules: Vault engagement rules.
        tls: Upstream TLS policy.
        body_limit: Capture body limit.
        has_base: Whether any position has a non-empty base value, so the
            baseline ("Original") request is worth sending; false when the
            template has only empty insertion points.
    """

    attack:     Dict[str, Any]
    plan:       AttackPlan
    counts:     Dict[str, int]
    start:      int
    done:       FrozenSet[int]
    scope:      ScopePolicy
    rules:      EngagementRules
    tls:        UpstreamTLSPolicy
    body_limit: int
    has_base:   bool


async def load_setup(session_factory: async_sessionmaker[AsyncSession], bus: EventBus, attack_id: int) -> Optional[RunSetup]:
    """
    Read a run's inputs.

    Args:
        session_factory: Database session factory.
        bus: Event bus (for the services read through).
        attack_id: Attack primary key.

    Returns:
        RunSetup, or None when the attack is gone or no longer running.
    """

    async with session_factory() as session:
        attack = await AttackRepository(session).get(attack_id)

        if attack is None or attack.status != AttackStatus.RUNNING.value:
            return None

        vault = await VaultRepository(session).get(attack.vault_id)
        plan = build_plan({
            'scheme':       attack.scheme,
            'host':         attack.host,
            'port':         attack.port,
            'template':     attack.template,
            'strategy':     attack.strategy,
            'payload_sets': attack.payload_sets or [],
            'matchers':     attack.matchers or [],
            'options':      attack.options or {},
        })

        sizes: Dict[int, int] = {}

        for collection_id in plan.collection_ids():
            collection = await PayloadCollectionRepository(session).get(collection_id)
            sizes[collection_id] = collection.item_count or 0 if collection is not None else 0

        start = attack.next_index or 0
        done = await AttackResultRepository(session).indices_from(attack_id, start, SKIP_WINDOW + MAX_CONCURRENCY)

        return RunSetup(
            attack     = {
                'id':       attack.id,
                'vault_id': attack.vault_id,
                'actor':    attack.actor,
                'total':    attack.total or 0,
                'sent':     attack.sent or 0,
                'errors':   attack.errors or 0,
                'matched':  attack.matched or 0,
            },
            plan       = plan,
            counts     = plan.counts(sizes),
            start      = start,
            done       = frozenset(done),
            scope      = vault.scope,
            rules      = rules_from(vault.engagement),
            tls        = await UpstreamTLSService(session, bus).policy(),
            body_limit = await CaptureService(session, bus).body_limit(),
            has_base   = any(position.base for position in plan.template.positions),
        )
