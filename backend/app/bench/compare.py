"""
Comparing one benchmark run with an earlier one.

A single score answers "how good is it now"; a comparison answers "is it getting
better", which is the question a push to lead a benchmark actually lives on. This
reads two scorecards in their JSON form (`Scorecard.to_json`) — a saved baseline
and a fresh run — and reports what changed: the headline score, detection and
precision, the request budget, which weakness classes started or stopped being
detected, and which detectors grew or shrank their share of the traffic.

It is pure — it reads two dictionaries and returns a structured difference — so
it is tested on its own and does not need a live run.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Tuple


@dataclass(frozen=True)
class CweDelta:
    """How one weakness class's detection changed between two runs."""

    cwe:             str
    before_detected: int
    before_planted:  int
    after_detected:  int
    after_planted:   int

    @property
    def status(self) -> str:
        if self.before_planted == 0:
            return 'new'

        if self.after_planted == 0:
            return 'removed'

        if self.after_detected > self.before_detected:
            return 'improved'

        if self.after_detected < self.before_detected:
            return 'regressed'

        return 'unchanged'


@dataclass(frozen=True)
class EngineDelta:
    """How one detector's request cost changed between two runs."""

    engine: str
    before: int
    after:  int

    @property
    def delta(self) -> int:
        return self.after - self.before


@dataclass(frozen=True)
class Comparison:
    """
    The difference between a baseline run and a current one.

    Every headline figure is kept as a (before, after) pair so a renderer can
    show both and the delta; the per-class and per-detector lists carry the
    detail.
    """

    score:           Tuple[float, float]
    recall:          Tuple[float, float]
    precision:       Tuple[float, float]
    detected:        Tuple[int, int]
    planted:         Tuple[int, int]
    false_positives: Tuple[int, int]
    requests:        Tuple[int, int]
    by_cwe:          Tuple[CweDelta, ...]
    by_engine:       Tuple[EngineDelta, ...]

    @property
    def score_delta(self) -> float:
        return round(self.score[1] - self.score[0], 1)

    @property
    def requests_delta(self) -> int:
        return self.requests[1] - self.requests[0]

    @property
    def regressions(self) -> List[CweDelta]:
        """Classes detected less often than before — the changes that matter most."""

        return [item for item in self.by_cwe if item.status in ('regressed', 'removed')]

    @property
    def improvements(self) -> List[CweDelta]:
        """Classes detected more often than before, or newly covered."""

        return [item for item in self.by_cwe if item.status in ('improved', 'new')]


def _cwe_map(card: Dict[str, Any]) -> Dict[str, Tuple[int, int]]:
    return {row['cwe']: (int(row['detected']), int(row['planted'])) for row in card.get('by_cwe', [])}


def _engine_map(card: Dict[str, Any]) -> Dict[str, int]:
    return {row['engine']: int(row['requests']) for row in card.get('by_engine', [])}


def compare(baseline: Dict[str, Any], current: Dict[str, Any]) -> Comparison:
    """
    The difference between a baseline scorecard and a current one.

    Args:
        baseline: An earlier run's `Scorecard.to_json()`.
        current: The current run's `Scorecard.to_json()`.
    """

    before_cwe = _cwe_map(baseline)
    after_cwe = _cwe_map(current)
    cwe_deltas = tuple(
        CweDelta(
            cwe             = cwe,
            before_detected = before_cwe.get(cwe, (0, 0))[0],
            before_planted  = before_cwe.get(cwe, (0, 0))[1],
            after_detected  = after_cwe.get(cwe, (0, 0))[0],
            after_planted   = after_cwe.get(cwe, (0, 0))[1],
        )
        for cwe in sorted(set(before_cwe) | set(after_cwe))
    )

    before_engine = _engine_map(baseline)
    after_engine = _engine_map(current)
    engine_deltas = tuple(
        EngineDelta(engine=engine, before=before_engine.get(engine, 0), after=after_engine.get(engine, 0))
        for engine in sorted(set(before_engine) | set(after_engine), key=lambda name: (-after_engine.get(name, 0), name))
    )

    def pair(key: str, cast: Any = float) -> Tuple[Any, Any]:
        return cast(baseline.get(key, 0) or 0), cast(current.get(key, 0) or 0)

    return Comparison(
        score           = pair('score', float),
        recall          = pair('recall', float),
        precision       = pair('precision', float),
        detected        = pair('detected', int),
        planted         = pair('planted', int),
        false_positives = pair('false_positives', int),
        requests        = pair('requests', int),
        by_cwe          = cwe_deltas,
        by_engine       = engine_deltas,
    )


def _arrow(delta: float) -> str:
    return '▲' if delta > 0 else ('▼' if delta < 0 else '—')


def render_comparison_markdown(comparison: Comparison) -> str:
    """
    A short Markdown report of what changed between two runs: the headline
    deltas, then regressions (the changes worth acting on), improvements, and
    any detector whose request cost moved.
    """

    before, after = comparison.score
    lines = [
        '# Phantom detection benchmark — change since baseline',
        '',
        f'- Score: {before} → {after}  ({_arrow(comparison.score_delta)} {comparison.score_delta:+})',
        f'- Detection: {comparison.detected[0]}/{comparison.planted[0]} → {comparison.detected[1]}/{comparison.planted[1]}',
        f'- False positives: {comparison.false_positives[0]} → {comparison.false_positives[1]}',
        f'- Requests: {comparison.requests[0]:,} → {comparison.requests[1]:,}  ({_arrow(comparison.requests_delta)} {comparison.requests_delta:+,})',
    ]

    if comparison.regressions:
        lines += ['', '## Regressions', '']
        lines += [
            f'- {item.cwe}: {item.before_detected}/{item.before_planted} → {item.after_detected}/{item.after_planted}'
            for item in comparison.regressions
        ]

    if comparison.improvements:
        lines += ['', '## Improvements', '']
        lines += [
            f'- {item.cwe}: {item.before_detected}/{item.before_planted} → {item.after_detected}/{item.after_planted}'
            for item in comparison.improvements
        ]

    moved = [item for item in comparison.by_engine if item.delta != 0]

    if moved:
        lines += ['', '## Cost change by detector', '', '| Detector | Requests | Change |', '| --- | --- | --- |']
        lines += [f'| {item.engine} | {item.before:,} → {item.after:,} | {_arrow(item.delta)} {item.delta:+,} |' for item in moved]

    if not (comparison.regressions or comparison.improvements or moved):
        lines += ['', '_No change in detection or detector cost._']

    return '\n'.join(lines).rstrip() + '\n'
