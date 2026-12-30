"""
Attack paths (`docs/roadmap/m11-autonomous-operations.md`, CHAINING): how a
chain of findings composes into a higher outcome.

A path is read off a committed plan, not stored separately. Its nodes are
the completed objectives that proved something — a finding or an objective
met — and its edges are the real links between them: a fact one objective
produced that the next required (the won state carried forward, such as a
credential extracted by one finding and used by the next), or an explicit
prerequisite between the two. Each link carries its own evidence and the
facts it passed on, which is the control that rules out coincidence.

Everything here is pure: it derives paths from the plan and never mutates.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from app.core.plan.graph import Objective, Outcome, Plan, Status, by_id
from app.core.plan.killchain import ChainReach, ORDER, TITLES, normalize, reach


_KEY = {title: key for key, title in TITLES.items()}
"""Tactic title back to its canonical key, to order a reach by its last tactic."""


PROVEN = frozenset({Outcome.FINDING, Outcome.OBJECTIVE_MET})
"""The outcomes that make a completed objective a link in an attack path."""

MAX_PATHS = 50
"""Upper bound on paths returned, applied after sorting longest-first."""

ENUMERATION_LIMIT = 2000
"""A separate, far larger guard on paths *enumerated*, so a dense graph cannot
blow up. It bounds the walk; the longest `MAX_PATHS` of what it enumerates are
returned. It sits well above `MAX_PATHS` so a realistic plan is enumerated in
full and the longest chain is never dropped by the result cap — the defect of
capping enumeration at `MAX_PATHS` and only then sorting."""

SEVERITY_ORDER = ('info', 'low', 'medium', 'high', 'critical')
"""Severity names low to high; a path's severity is one of these or None."""

_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}

CROSS_TACTIC_BUMP = 3
"""A path crossing this many ATT&CK tactics is one severity level worse."""


@dataclass(frozen=True)
class Link:
    """
    One step of an attack path: a proven objective and the won state it
    received from the step before.
    """

    objective:     str
    title:         str
    outcome:       str
    evidence_path: str
    via_facts:     Tuple[str, ...] = ()
    severity:      Optional[str] = None
    tactic:        Optional[str] = None


def composite_severity(links: List[Link]) -> Optional[str]:
    """
    The severity a chain composes: the worst severity among its links,
    raised one level (capped at critical) when the chain crosses
    ``CROSS_TACTIC_BUMP`` or more distinct ATT&CK tactics — because a long
    cross-tactic chain is worse than its worst single step. None when no
    link carries a severity.
    """

    graded = [link for link in links if link.severity in _RANK]

    if not graded:
        return None

    rank = max(_RANK[link.severity] for link in graded)
    tactics = {link.tactic for link in graded if link.tactic}

    if len(tactics) >= CROSS_TACTIC_BUMP:
        rank = min(len(SEVERITY_ORDER) - 1, rank + 1)

    return SEVERITY_ORDER[rank]


def best_reach(chains: List[List[Link]]) -> Optional[ChainReach]:
    """
    The furthest a single attack path reaches along the kill chain.

    Of the plan's paths, the one that reaches the latest tactic — and, among
    those, spans the most — is the engagement's deepest demonstrated chain.
    Its reach says whether the operation has shown an end-to-end attack (entry
    to impact) or only fragments.

    Args:
        chains: The attack paths, as `attack_paths` returns them.

    Returns:
        The deepest path's reach, or None when there are no paths.
    """

    reaches = [reach(link.tactic for link in chain) for chain in chains]

    if not reaches:
        return None

    def depth(item: ChainReach) -> Tuple[int, int]:
        last = ORDER.index(_KEY[item.last]) if item.last in _KEY else -1
        return (last, item.span)

    return max(reaches, key=depth)


def _proven(objective: Objective) -> bool:
    return objective.status == Status.COMPLETED and objective.outcome in PROVEN


def _edges(plan: Plan, nodes: Dict[str, Objective]) -> Dict[str, Dict[str, Tuple[str, ...]]]:
    """
    Edges between proven objectives, as predecessor -> successor -> the
    fact ids carried across. An edge exists when the predecessor produced a
    recorded, un-revoked fact the successor required, or when the successor
    names the predecessor as an explicit prerequisite.
    """

    live_facts: Dict[str, Set[str]] = {}

    for fact in plan.facts:
        if not fact.revoked and fact.evidence_path and fact.producer_id in nodes:
            live_facts.setdefault(fact.producer_id, set()).add(fact.id)

    out: Dict[str, Dict[str, Tuple[str, ...]]] = {key: {} for key in nodes}

    for successor in nodes.values():
        prerequisites = set(successor.prereqs.blocked_by)

        for group in successor.prereqs.any_of:
            prerequisites.update(group)

        required = set(successor.prereqs.required_fact_ids)

        for predecessor in nodes.values():
            if predecessor.id == successor.id:
                continue

            carried = tuple(sorted(live_facts.get(predecessor.id, set()) & required))

            if carried or predecessor.id in prerequisites:
                out[predecessor.id][successor.id] = carried

    return out


def attack_paths(plan: Plan) -> List[List[Link]]:
    """
    The attack paths of a plan: the maximal chains of two or more proven
    objectives, longest first. Each chain runs from a proven objective that
    nothing proven led to, to one that leads to nothing proven further, and
    every link carries its evidence and the facts it received.

    Returns:
        Chains of Links; empty when no two proven objectives are linked.
    """

    nodes = {objective.id: objective for objective in plan.objectives if _proven(objective)}

    if len(nodes) < 2:
        return []

    edges = _edges(plan, nodes)
    has_incoming = {successor for successors in edges.values() for successor in successors}
    sources = [key for key in nodes if key not in has_incoming]

    # A node reachable only inside a (hypothetical) cycle would have no
    # source; the prerequisite graph is acyclic, so fall back to all nodes.
    starts = sources or list(nodes)

    paths: List[List[Tuple[str, Tuple[str, ...]]]] = []

    def walk(node: str, carried: Tuple[str, ...], trail: List[Tuple[str, Tuple[str, ...]]], seen: Set[str]) -> None:
        trail = trail + [(node, carried)]

        successors = {nxt: viz for nxt, viz in edges[node].items() if nxt not in seen}

        if not successors:
            if len(trail) >= 2:
                paths.append(trail)

            return

        for nxt, viz in successors.items():
            if len(paths) >= ENUMERATION_LIMIT:
                return

            walk(nxt, viz, trail, seen | {node})

    for start in starts:
        if len(paths) >= ENUMERATION_LIMIT:
            break

        walk(start, (), [], set())

    chains = [
        [Link(objective=key, title=nodes[key].title, outcome=nodes[key].outcome.value, evidence_path=nodes[key].evidence_path or '', via_facts=carried, severity=nodes[key].severity, tactic=normalize(nodes[key].phase)) for key, carried in trail]
        for trail in paths
    ]

    # Sort longest-first, then cap: the longest chains (and the composite
    # severity they carry) survive the bound, instead of being lost to whatever
    # the walk happened to enumerate first.
    chains.sort(key=len, reverse=True)

    return chains[:MAX_PATHS]
