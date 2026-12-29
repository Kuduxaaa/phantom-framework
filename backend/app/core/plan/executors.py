"""
Real-tool executor bindings for the dispatcher.

The dispatcher (`app.core.plan.dispatcher`) drives a plan but runs nothing
itself: it hands each ready objective to an *executor*. This module provides
executors that run an actual Phantom detector and fold its result back into
the plan, so the control loop is demonstrably driving real tools, not a
stand-in. The pure graph and dispatch modules do not import this one — the
dependency on the scanners lives here, at the binding layer, by design.

An executor built here looks up the evidence an objective needs from a
caller-supplied map (the target, headers or captures that recon and the proxy
gathered for it) and returns a `StepResult`. The caller is still the one that
has gathered that evidence inside the engagement's scope; this layer only
turns it into a verdict with a real finding.
"""

import json

from pathlib import Path
from typing import Dict, List, Optional

from app.core.plan.dispatcher import Executor, StepResult
from app.core.plan.graph import Objective, Outcome
from app.core.plan.paths import SEVERITY_ORDER
from app.core.scanners import headers


def _worst(issues: List[Dict]) -> str:
    """
    The severity to carry for a set of issues: the highest any of them reaches.
    """

    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    return max((issue.get('severity', 'info') for issue in issues), key=lambda name: rank.get(name, 0))


def header_scan(
    targets:      Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that assesses the security headers a target declared.

    For each objective it runs Phantom's real header detector
    (`app.core.scanners.headers.assess`) on that objective's response, writes
    the issues it finds to the engagement workspace as the objective's
    evidence, and returns a finding carrying the worst issue's severity, or a
    clean no-finding when the headers hold up. An objective with no target in
    the map is reported as no-finding with no evidence, so the dispatcher does
    not stall on work this executor cannot run.

    Args:
        targets: Each objective id mapped to its response — ``{'url', 'headers',
            'set_cookies'}`` — as recon and the proxy captured it.
        evidence_dir: The workspace directory the issue files are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        target = targets.get(objective.id)

        if target is None:
            return StepResult(outcome=Outcome.NO_FINDING)

        issues = headers.assess(
            target.get('url', ''),
            target.get('headers', {}),
            target.get('set_cookies'),
        )

        if not issues:
            return StepResult(outcome=Outcome.NO_FINDING)

        path = evidence_dir / f'{objective.id}.json'
        path.write_text(json.dumps(issues, indent=2), encoding='utf-8')

        return StepResult(outcome=Outcome.FINDING, evidence_path=str(path), severity=_worst(issues))

    return execute
