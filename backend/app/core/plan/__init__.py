"""
The operation plan: the orchestrator's executable work graph for an
authorized engagement (`docs/roadmap/m11-autonomous-operations.md`).

This package holds the pure graph logic — validation, the ready frontier,
and fact invalidation — with no database or model dependency, so it can be
exercised on plain objects and reasoned about on its own. Persistence,
authorization and dispatch are the plan service's, built on top of it.
"""

from app.core.plan.graph import (
    FINAL,
    OPEN,
    Fact,
    Objective,
    Outcome,
    Plan,
    Prereqs,
    Status,
    invalidate_fact,
    met_parents,
    ordered_frontier,
    prereqs_satisfied,
    ready_frontier,
    resolved_inputs,
    unmet,
    validate,
)
from app.core.plan.paths import Link, attack_paths, best_reach, composite_severity
from app.core.plan.killchain import ChainReach, TACTICS, TacticCoverage, coverage, normalize, reach
from app.core.plan.progress import Blocker, Progress, assess
from app.core.plan.budget import Capacity, capacity
from app.core.plan.dispatcher import AsyncExecutor, DriveResult, Executor, StepResult, drive, drive_async, threaded
from app.core.plan.bridge import StaticSink, objectives_from_sinks, phase_for, sink_fact_id, sinks_from_findings
from app.core.plan.executors import AgentBrief, AgentRun, BaselineVerdict, Decide, DetectorHit, ErrorEngine, MissingInput, NoProgress, access_probe, agent_executor, baseline_verdict_probe, detector_probe, error_oracle_probe, header_scan, nosqli_error_probe, phpi_probe, sqli_error_probe, ssrf_probe, ssti_probe, traversal_probe, xpathi_error_probe
from app.core.plan.driver import AgentTurn, AutonomousResult, Budget, Verify, operate

__all__ = [
    'Link',
    'attack_paths',
    'best_reach',
    'composite_severity',
    'ChainReach',
    'TACTICS',
    'TacticCoverage',
    'coverage',
    'normalize',
    'reach',
    'Blocker',
    'Progress',
    'assess',
    'Capacity',
    'capacity',
    'AsyncExecutor',
    'DriveResult',
    'Executor',
    'StepResult',
    'drive',
    'drive_async',
    'threaded',
    'access_probe',
    'agent_executor',
    'AgentBrief',
    'AgentRun',
    'header_scan',
    'error_oracle_probe',
    'sqli_error_probe',
    'nosqli_error_probe',
    'xpathi_error_probe',
    'ErrorEngine',
    'baseline_verdict_probe',
    'ssti_probe',
    'phpi_probe',
    'traversal_probe',
    'ssrf_probe',
    'BaselineVerdict',
    'detector_probe',
    'Decide',
    'DetectorHit',
    'MissingInput',
    'NoProgress',
    'AgentTurn',
    'AutonomousResult',
    'Budget',
    'Verify',
    'operate',
    'StaticSink',
    'objectives_from_sinks',
    'sinks_from_findings',
    'phase_for',
    'sink_fact_id',
    'FINAL',
    'OPEN',
    'Fact',
    'Objective',
    'Outcome',
    'Plan',
    'Prereqs',
    'Status',
    'invalidate_fact',
    'met_parents',
    'ordered_frontier',
    'prereqs_satisfied',
    'ready_frontier',
    'resolved_inputs',
    'unmet',
    'validate',
]
