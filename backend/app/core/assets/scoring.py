"""
Computed state of an asset: its scope against the workspace's rules and its
aggregated confidence.

Scope is `in` when the workspace's rules allow the asset's host, `out` when
an exclusion matches it or the workspace has inclusion rules that do not
cover it, and `unknown` when the workspace has no inclusion rules or the
asset has no host (a technology shared by many hosts, a repository).
Scope says nothing about permission to test: that stays the
researcher's review decision and the workspace's scope enforcement.

Confidence combines the strongest observation of each source kind as
independent evidence: `1 - prod(1 - c)`. Two sources at 0.6 give 0.84;
one manual or imported entry gives 1.
"""

from typing import Dict, Iterable, Optional

from app.core.assets.types import ScopeState
from app.core.scope import ScopePolicy


def scope_state(policy: ScopePolicy, host: Optional[str]) -> ScopeState:
    """
    Where a host stands against a workspace's scope.

    Args:
        policy: The workspace's scope policy.
        host: Canonical host of the asset, or None.

    Returns:
        The scope state; unknown while the scope is off.
    """

    if not host or not policy.enabled:
        return ScopeState.UNKNOWN

    probe = f'[{host}]' if ':' in host else host

    if policy.covers_host(probe):
        return ScopeState.IN

    if policy.include or ScopePolicy(include=policy.exclude).allows(probe):
        return ScopeState.OUT

    return ScopeState.UNKNOWN


def combined_confidence(values: Iterable[float]) -> float:
    """
    Independent pieces of evidence combined, rounded to three places.
    """

    remaining = 1.0

    for value in values:
        remaining *= 1.0 - min(max(float(value), 0.0), 1.0)

    return round(1.0 - remaining, 3)


def source_confidence(sources: Dict[str, Dict[str, float]]) -> float:
    """
    The aggregated confidence of an asset from its `sources` summary
    (`{kind: {count, confidence, ...}}`).
    """

    return combined_confidence(entry.get('confidence', 0.0) for entry in sources.values() if entry.get('count', 0) > 0)
