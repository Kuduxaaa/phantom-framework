"""
Recompute the scope state of a workspace's assets.

Scope depends only on an asset's host, so each distinct host is checked
once. Every change is recorded in the asset's history (`scoped`, actor
`system`) in the caller's transaction: a workspace's scope change and the
new states commit together.
"""

from typing import Dict, List, Optional, Tuple

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.assets.scoring import scope_state
from app.core.scope import ScopePolicy
from app.models import AssetEvent
from app.repositories.asset import AssetRepository


async def rescope_assets(session: AsyncSession, policy: ScopePolicy) -> List[Tuple[int, str, str]]:
    """
    Set every asset's scope state from a policy.

    Args:
        session: Unit of work.
        policy: The workspace's scope policy.

    Returns:
        (asset id, previous, new) of the assets that changed.
    """

    assets = AssetRepository(session)
    states: Dict[Optional[str], str] = {}
    changes: List[Tuple[int, str, str]] = []

    for asset_id, host, current in await assets.scoped_rows():
        if host not in states:
            states[host] = scope_state(policy, host).value

        if states[host] != current:
            changes.append((asset_id, current, states[host]))

    for state in sorted({new for _id, _old, new in changes}):
        await assets.set_scope([asset_id for asset_id, _old, new in changes if new == state], state)

    session.add_all([
        AssetEvent(asset_id=asset_id, kind='scoped', actor='system', details={'from': old, 'to': new})
        for asset_id, old, new in changes
    ])

    await session.flush()

    return changes
