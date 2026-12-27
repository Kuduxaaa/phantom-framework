"""
Running Phantom's detectors against a benchmark target.

The runner assembles the native scan pipeline exactly as a real scan does —
the crawler followed by the behavioural detectors and the signature stage —
but drives it in-process against a benchmark target with a finding collector in
place of the database. No model and no network are involved, so a run is fully
deterministic and reproducible: the same suite always exercises the same
detectors in the same way.

The research stage (the model-driven pentester) is deliberately left out here;
it is measured separately where a model is available, because it is not
reproducible without one.
"""

import asyncio
import time

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from app.bench.serving import serving
from app.bench.targets import BenchTarget, make_handler
from app.core.scope import ScopePolicy
from app.core.signatures.compiler import compile_signature
from app.engines import FindingReport, ScanContext, engine_registry
from app.engines.http import ScopedHTTPClient


# The native pipeline a default scan runs, without the model-driven research
# stage (which needs a model and is scored separately).
DEFAULT_ENGINES: Tuple[str, ...] = (
    'crawler', 'reflection', 'headers', 'injection', 'redirect',
    'traversal', 'ssti', 'cmdi', 'phpi', 'xpathi', 'xxe', 'ssrf', 'signature',
)

TEMPLATES = Path(__file__).resolve().parents[2] / 'templates'

TIMEOUT = 10

CONCURRENCY = 10


@dataclass(frozen=True)
class PipelineRun:
    """
    One pipeline run against one address.

    Attributes:
        findings: Every finding the detectors reported.
        seconds: Wall-clock time the run took.
        engine_requests: Requests each engine made, by engine name, when the
            run was given a request counter; empty otherwise. The crawler
            dominates; the figure shows where a detector's probing budget goes.
    """

    findings:        List[FindingReport]
    seconds:         float
    engine_requests: Dict[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class TargetRun:
    """
    A target run in both modes: what the detectors reported, and the traffic
    each mode cost.

    Attributes:
        target: The target that was run.
        vulnerable: The run against the vulnerable mode (the detection oracle).
        hardened: The run against the hardened mode (the false-positive oracle).
        vulnerable_requests: Requests the vulnerable target answered.
        hardened_requests: Requests the hardened target answered.
    """

    target:              BenchTarget
    vulnerable:          PipelineRun
    hardened:            PipelineRun
    vulnerable_requests: int = 0
    hardened_requests:   int = 0

    @property
    def requests(self) -> int:
        return self.vulnerable_requests + self.hardened_requests

    @property
    def seconds(self) -> float:
        return self.vulnerable.seconds + self.hardened.seconds

    @property
    def engine_requests(self) -> Dict[str, int]:
        """Requests each engine made across both modes, by engine name."""

        merged: Dict[str, int] = dict(self.vulnerable.engine_requests)

        for name, count in self.hardened.engine_requests.items():
            merged[name] = merged.get(name, 0) + count

        return merged


@lru_cache(maxsize=1)
def builtin_signatures() -> Tuple[Dict, ...]:
    """
    The compiled built-in signatures, as the signature stage expects them
    (`pk`, `definition`, `builtin`). The community library is left out, as it
    is in a default scan's built-in set.
    """

    entries = []

    for index, path in enumerate(sorted(TEMPLATES.rglob('*.yaml'))):
        if 'community' in path.parts:
            continue

        definition = compile_signature(path.read_text(encoding='utf-8')).definition
        entries.append({'pk': index + 1, 'definition': definition, 'builtin': True})

    return tuple(entries)


async def run_against(base_url: str, engines: Tuple[str, ...] = DEFAULT_ENGINES, *, timeout: int = TIMEOUT, concurrency: int = CONCURRENCY, seeds: Optional[Dict[str, Tuple]] = None, count: Optional[Callable[[], int]] = None) -> PipelineRun:
    """
    Run the native pipeline against one address and collect its findings.

    Args:
        base_url: The address to scan (a loopback benchmark target).
        engines: The engine names to run, in order.
        timeout: Per-request timeout in seconds.
        concurrency: Requests in flight at once.
        seeds: Traffic a real scan would have captured, placed in the scan
            context's inputs for the detectors that work from recorded
            requests (today only `xml_points`, for the XXE detector).
        count: Reads the running total of requests the target has answered. When
            given, the run attributes requests to each engine by the delta the
            engine's run produced; engines run in sequence, so the delta is that
            engine's alone.
    """

    findings: List[FindingReport] = []

    async def collect(finding: FindingReport) -> int:
        findings.append(finding)

        return len(findings)

    inputs: Dict[str, object] = {'signatures': [dict(entry) for entry in builtin_signatures()]}

    for key, value in (seeds or {}).items():
        inputs[key] = [dict(point) for point in value]

    client = ScopedHTTPClient(ScopePolicy.from_rules({'in': ['127.0.0.1']}), timeout=timeout)
    context = ScanContext(
        scan_id   = 0,
        base_url  = base_url,
        config    = {'url': base_url, 'crawl': {}, 'http': {'concurrency': concurrency}, 'signatures': {'selection': 'smart'}},
        http      = client,
        inputs    = inputs,
    )
    context.on_finding = collect

    engine_requests: Dict[str, int] = {}
    started = time.monotonic()

    try:
        seen = count() if count is not None else 0

        for engine in engine_registry.pipeline(list(engines)):
            await engine.run(context)

            if count is not None:
                now = count()
                engine_requests[engine.name] = engine_requests.get(engine.name, 0) + (now - seen)
                seen = now
    finally:
        await client.close()

    return PipelineRun(findings=findings, seconds=time.monotonic() - started, engine_requests=engine_requests)


def run_target(target: BenchTarget, engines: Tuple[str, ...] = DEFAULT_ENGINES, *, timeout: int = TIMEOUT, concurrency: int = CONCURRENCY) -> TargetRun:
    """
    Run one target in both modes and return what each revealed.
    """

    handler = make_handler(target)

    with serving(target.name, 'vulnerable', handler) as served:
        vulnerable = asyncio.run(run_against(served.url, engines, timeout=timeout, concurrency=concurrency, seeds=target.seeds, count=served.count))
        vulnerable_requests = served.count()

    with serving(target.name, 'hardened', handler) as served:
        hardened = asyncio.run(run_against(served.url, engines, timeout=timeout, concurrency=concurrency, seeds=target.seeds, count=served.count))
        hardened_requests = served.count()

    return TargetRun(
        target              = target,
        vulnerable          = vulnerable,
        hardened            = hardened,
        vulnerable_requests = vulnerable_requests,
        hardened_requests   = hardened_requests,
    )
