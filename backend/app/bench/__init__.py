"""
Phantom's detection benchmark.

A reproducible, model-free measure of Phantom's native detectors: a library of
small web targets with weaknesses known in advance (`targets`), a runner that
drives the real scan pipeline against them in-process (`runner`), scoring of
the findings against ground truth (`scoring`), and a readable report
(`report`). `suite.run_suite` ties them together into one `Scorecard`.

The point is a yardstick: the same suite always exercises the same detectors
the same way, so a change's effect on detection and on false positives is a
number that holds still between runs and can be compared with other tools.
"""

from app.bench.compare import Comparison, compare, render_comparison_markdown
from app.bench.report import render_html, render_markdown
from app.bench.runner import DEFAULT_ENGINES, PipelineRun, TargetRun, run_against, run_target
from app.bench.scoring import EngineCost, Scorecard, TargetScore, build_scorecard, normalize_cwe, score_target
from app.bench.suite import run_suite, runs_and_scorecard, score_run
from app.bench.targets import TARGETS, BenchTarget, PlantedVuln, by_name, make_handler


__all__ = [
    'DEFAULT_ENGINES',
    'PipelineRun',
    'TargetRun',
    'run_against',
    'run_target',
    'Scorecard',
    'TargetScore',
    'EngineCost',
    'build_scorecard',
    'normalize_cwe',
    'score_target',
    'run_suite',
    'runs_and_scorecard',
    'score_run',
    'render_markdown',
    'render_html',
    'Comparison',
    'compare',
    'render_comparison_markdown',
    'TARGETS',
    'BenchTarget',
    'PlantedVuln',
    'by_name',
    'make_handler',
]
