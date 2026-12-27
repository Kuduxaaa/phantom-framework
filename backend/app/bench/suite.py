"""
Running the whole benchmark suite and scoring it.

This is the glue: it runs each target in both modes through the native pipeline
(`app.bench.runner`) and scores the findings against ground truth
(`app.bench.scoring`), returning one `Scorecard` for the run. It is where a
caller — a test, the CLI or a future UI — starts a reproducible benchmark.
"""

from typing import List, Optional, Sequence, Tuple

from app.bench.runner import TargetRun, run_target
from app.bench.scoring import Scorecard, TargetScore, build_scorecard, score_target
from app.bench.targets import TARGETS, BenchTarget


def score_run(run: TargetRun) -> TargetScore:
    """
    Score one already-executed target run.
    """

    return score_target(
        run.target,
        run.vulnerable.findings,
        run.hardened.findings,
        requests        = run.requests,
        seconds         = run.seconds,
        engine_requests = run.engine_requests,
    )


def run_suite(targets: Sequence[BenchTarget] = TARGETS, *, generated_at: Optional[str] = None) -> Scorecard:
    """
    Run and score every target in `targets`.

    Args:
        targets: The targets to run; the whole library by default.
        generated_at: An ISO timestamp to stamp the scorecard with, if the
            caller has one (the modules cannot read the clock themselves).
    """

    scores: List[TargetScore] = [score_run(run_target(target)) for target in targets]

    return build_scorecard(scores, generated_at=generated_at)


def runs_and_scorecard(targets: Sequence[BenchTarget] = TARGETS, *, generated_at: Optional[str] = None) -> Tuple[List[TargetRun], Scorecard]:
    """
    Run every target and return both the raw runs and the scorecard, for a
    caller that wants the findings as well as the score.
    """

    runs = [run_target(target) for target in targets]
    scorecard = build_scorecard([score_run(run) for run in runs], generated_at=generated_at)

    return runs, scorecard
