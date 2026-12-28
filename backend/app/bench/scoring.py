"""
Scoring a benchmark run against ground truth.

A detector is measured against two things at once: how many of a target's
planted weaknesses its vulnerable mode reveals (detection, or recall), and how
much it reports against the hardened mode that has none (false positives, which
bound precision). The two together are the honest measure a public benchmark
reports; neither alone is.

The scoring is pure — it reads finding records and the ground truth and returns
numbers — so it is tested on its own, apart from any live run, and a run's
numbers are reproducible from the findings it produced.

A finding is credited to a planted weakness when they share a CWE. When a
target plants two weaknesses of the same CWE (two files left readable, say),
the address disambiguates them, so one finding cannot be credited to both.
Findings on the vulnerable target whose CWE was not planted are reported as
unexpected — often a real secondary issue, like the verbose error a SQL
injection route also leaks — and never counted against precision; only findings
on the hardened twin are.
"""

import re

from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple
from urllib.parse import urlsplit

from app.bench.targets import BenchTarget


class Finding(Protocol):
    """
    The part of a finding the scorer reads.
    """

    cwe_id:       Optional[str]
    affected_url: Optional[str]


def normalize_cwe(value: Optional[str]) -> Optional[str]:
    """
    A CWE identifier as `CWE-<n>`, from `CWE-79`, `cwe-79` or `79`; None when
    there is no number in it.
    """

    if not value:
        return None

    match = re.search(r'(\d+)', str(value))

    return f'CWE-{match.group(1)}' if match else None


def _path(finding: Finding) -> str:
    return urlsplit(finding.affected_url or '').path or '/'


@dataclass(frozen=True)
class Outcome:
    """
    Whether one planted weakness was detected.
    """

    cwe:       str
    title:     str
    path:      str
    severity:  str
    detected:  bool


@dataclass(frozen=True)
class FalsePositive:
    """
    A finding reported against a hardened target, which has no weakness.
    """

    cwe:  Optional[str]
    path: str


@dataclass(frozen=True)
class TargetScore:
    """
    One target's result.

    Attributes:
        name: The target's machine name.
        title: The target's human name.
        outcomes: One per planted weakness, detected or missed.
        false_positives: Findings against the hardened twin.
        unexpected: CWEs found on the vulnerable target that were not planted.
        requests: Requests both modes answered.
        seconds: Wall-clock time both modes took.
        engine_requests: Requests each engine made across both modes, by name;
            empty when the run did not attribute them.
    """

    name:            str
    title:           str
    outcomes:        Tuple[Outcome, ...]
    false_positives: Tuple[FalsePositive, ...]
    unexpected:      Tuple[str, ...]
    requests:        int
    seconds:         float
    engine_requests: Dict[str, int] = field(default_factory=dict)

    @property
    def detected(self) -> int:
        return sum(1 for outcome in self.outcomes if outcome.detected)

    @property
    def planted(self) -> int:
        return len(self.outcomes)


def _detected_indices(target: BenchTarget, findings: Sequence[Finding]) -> set:
    """
    The indices of the planted weaknesses a set of findings covers, crediting
    each finding to at most one weakness and matching by CWE, with the address
    breaking a tie between weaknesses of the same CWE.
    """

    paths_by_cwe: Dict[str, List[str]] = defaultdict(list)

    for finding in findings:
        cwe = normalize_cwe(finding.cwe_id)

        if cwe is not None:
            paths_by_cwe[cwe].append(_path(finding))

    planted_by_cwe: Dict[str, List[int]] = defaultdict(list)

    for index, vuln in enumerate(target.vulns):
        planted_by_cwe[vuln.cwe].append(index)

    detected: set = set()

    for cwe, indices in planted_by_cwe.items():
        found_paths = paths_by_cwe.get(cwe, [])

        if not found_paths:
            continue

        if len(indices) == 1:
            detected.add(indices[0])

            continue

        for index in indices:
            if any(path == target.vulns[index].path for path in found_paths):
                detected.add(index)

    return detected


def score_target(target: BenchTarget, vulnerable: Sequence[Finding], hardened: Sequence[Finding], *, requests: int = 0, seconds: float = 0.0, engine_requests: Optional[Dict[str, int]] = None) -> TargetScore:
    """
    Score one target from the findings each of its modes produced.

    Args:
        target: The target and its ground truth.
        vulnerable: Findings against the vulnerable mode.
        hardened: Findings against the hardened mode.
        requests: Requests both modes answered, for the efficiency figures.
        seconds: Wall-clock time both modes took.
        engine_requests: Requests each engine made, by name, for the
            per-detector cost breakdown.
    """

    detected = _detected_indices(target, vulnerable)
    outcomes = tuple(
        Outcome(cwe=vuln.cwe, title=vuln.title, path=vuln.path, severity=vuln.severity, detected=index in detected)
        for index, vuln in enumerate(target.vulns)
    )

    planted_cwes = {vuln.cwe for vuln in target.vulns}
    seen: set = set()
    unexpected: List[str] = []

    for finding in vulnerable:
        cwe = normalize_cwe(finding.cwe_id)

        if cwe is not None and cwe not in planted_cwes and cwe not in seen:
            seen.add(cwe)
            unexpected.append(cwe)

    false_positives = tuple(FalsePositive(cwe=normalize_cwe(finding.cwe_id), path=_path(finding)) for finding in hardened)

    return TargetScore(
        name            = target.name,
        title           = target.title,
        outcomes        = outcomes,
        false_positives = false_positives,
        unexpected      = tuple(unexpected),
        requests        = requests,
        seconds         = round(seconds, 2),
        engine_requests = dict(engine_requests or {}),
    )


@dataclass(frozen=True)
class CweScore:
    cwe:      str
    planted:  int
    detected: int


@dataclass(frozen=True)
class EngineCost:
    """How many requests one engine made across the whole suite."""

    engine:   str
    requests: int


@dataclass(frozen=True)
class Scorecard:
    """
    The whole suite's result.

    Attributes:
        targets: One score per target.
        detected: Planted weaknesses detected.
        planted: Planted weaknesses in all.
        false_positives: Findings against hardened twins.
        requests: Requests the whole suite answered.
        seconds: Wall-clock time the whole suite took.
        by_cwe: Detection per CWE, across targets.
        by_engine: Requests per engine, across targets; empty when unattributed.
        generated_at: When the run was stamped, if it was.
    """

    targets:         Tuple[TargetScore, ...]
    detected:        int
    planted:         int
    false_positives: int
    requests:        int
    seconds:         float
    by_cwe:          Tuple[CweScore, ...]
    by_engine:       Tuple[EngineCost, ...] = ()
    generated_at:    Optional[str] = None

    @property
    def recall(self) -> float:
        return self.detected / self.planted if self.planted else 0.0

    @property
    def precision(self) -> float:
        caught = self.detected

        return caught / (caught + self.false_positives) if (caught + self.false_positives) else 1.0

    @property
    def f1(self) -> float:
        recall, precision = self.recall, self.precision

        return 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    @property
    def score(self) -> float:
        """
        The headline figure, 0 to 100: the F1 of detection and precision.
        """

        return round(self.f1 * 100, 1)

    def to_json(self) -> Dict[str, Any]:
        return {
            'score':           self.score,
            'recall':          round(self.recall, 4),
            'precision':       round(self.precision, 4),
            'f1':              round(self.f1, 4),
            'detected':        self.detected,
            'planted':         self.planted,
            'false_positives': self.false_positives,
            'requests':        self.requests,
            'seconds':         round(self.seconds, 2),
            'generated_at':    self.generated_at,
            'by_cwe':          [asdict(item) for item in self.by_cwe],
            'by_engine':       [asdict(item) for item in self.by_engine],
            'targets':         [{
                'name':            target.name,
                'title':           target.title,
                'detected':        target.detected,
                'planted':         target.planted,
                'false_positives': len(target.false_positives),
                'unexpected':      list(target.unexpected),
                'requests':        target.requests,
                'seconds':         target.seconds,
                'outcomes':        [asdict(outcome) for outcome in target.outcomes],
            } for target in self.targets],
        }


def build_scorecard(target_scores: Sequence[TargetScore], generated_at: Optional[str] = None) -> Scorecard:
    """
    Aggregate per-target scores into the suite's scorecard.
    """

    planted_by_cwe: Dict[str, int] = defaultdict(int)
    detected_by_cwe: Dict[str, int] = defaultdict(int)

    for target in target_scores:
        for outcome in target.outcomes:
            planted_by_cwe[outcome.cwe] += 1
            detected_by_cwe[outcome.cwe] += int(outcome.detected)

    by_cwe = tuple(
        CweScore(cwe=cwe, planted=planted_by_cwe[cwe], detected=detected_by_cwe[cwe])
        for cwe in sorted(planted_by_cwe, key=lambda item: (-planted_by_cwe[item], item))
    )

    requests_by_engine: Dict[str, int] = defaultdict(int)

    for target in target_scores:
        for engine, count in target.engine_requests.items():
            requests_by_engine[engine] += count

    by_engine = tuple(
        EngineCost(engine=engine, requests=requests_by_engine[engine])
        for engine in sorted(requests_by_engine, key=lambda item: (-requests_by_engine[item], item))
    )

    return Scorecard(
        targets         = tuple(target_scores),
        detected        = sum(target.detected for target in target_scores),
        planted         = sum(target.planted for target in target_scores),
        false_positives = sum(len(target.false_positives) for target in target_scores),
        requests        = sum(target.requests for target in target_scores),
        seconds         = round(sum(target.seconds for target in target_scores), 2),
        by_cwe          = by_cwe,
        by_engine       = by_engine,
        generated_at    = generated_at,
    )
