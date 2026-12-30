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

import hashlib
import json
import re

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from app.core.access.content import Answer, read_content
from app.core.access.judge import judge, usable
from app.core.plan.dispatcher import Executor, StepResult
from app.core.plan.graph import Objective, Outcome
from app.core.plan.paths import SEVERITY_ORDER
from app.core.scanners import cmdi, headers, nosqli, phpi, redirect, sqli, ssrf, ssti, traversal, xpathi, xxe


_PLAIN_NAME = re.compile(r'(?!(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$))[a-z0-9_-][a-z0-9._-]*')


class MissingInput(LookupError):
    """
    Raised by an executor that has no captured input for an objective.

    The dispatcher blocks the objective as untested rather than letting it
    complete as a clean no-finding it never actually checked — so a coverage
    gap reads as a gap, not as tested-and-safe.
    """


class NoProgress(RuntimeError):
    """
    Raised by `agent_executor` when the agent returns nothing — it could not
    make progress on the objective.

    The dispatcher blocks the objective so the loop can replan or escalate,
    rather than recording an objective nobody actually tested as a clean
    no-finding. An agent that did test the objective and found nothing says so
    with ``StepResult(outcome=NO_FINDING)``; only returning None, "I got
    nowhere", blocks.
    """


def _worst(issues: List[Dict]) -> str:
    """
    The severity to carry for a set of issues: the highest any of them reaches.
    """

    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    return max((issue.get('severity', 'info') for issue in issues), key=lambda name: rank.get(name, 0))


def _evidence_path(evidence_dir: Path, objective_id: str) -> Path:
    """
    The file an objective's evidence is kept in, always inside evidence_dir.

    An objective's id is free text: it may hold a separator, a ``..`` or a
    character the file system refuses. A plain lower-case id names its file
    directly; any other is cleaned and told apart by a digest of the whole, so
    two ids never share a file, not even where case is ignored.
    """

    if _PLAIN_NAME.fullmatch(objective_id):
        return evidence_dir / f'{objective_id}.json'

    digest = hashlib.sha256(objective_id.encode('utf-8', 'surrogatepass')).hexdigest()[:12]
    readable = re.sub(r'[^a-z0-9]+', '-', objective_id.lower()).strip('-')[:60]

    return evidence_dir / f'{readable or "objective"}-{digest}.json'


def _finding(evidence_dir: Path, objective: Objective, evidence: object, severity: str) -> StepResult:
    """
    A finding for an objective, with its evidence written to the workspace.
    """

    path = _evidence_path(evidence_dir, objective.id)
    path.write_text(json.dumps(evidence, indent=2), encoding='utf-8')

    return StepResult(outcome=Outcome.FINDING, evidence_path=str(path), severity=severity)


def _responded(response: object) -> bool:
    """
    Whether a captured response is usable for a differential comparison.

    A differential oracle confirms by finding in the probe response what the
    baseline did not; it is only meaningful when *both* sides are a real
    answer. A missing or failed side — no mapping, an empty mapping, a request
    that was blocked, or a status_code of 0 or None (no response reached; the
    oracles read no other key) — makes the diff a lie: an empty
    baseline carries no marker, so an always-present marker in the probe would
    read as a confirmed hit against nothing. A comparing executor treats such a
    side as an untested gap (`MissingInput`), not a clean result, rather than
    letting it become a false finding.
    """

    if not isinstance(response, Mapping) or response.get('blocked'):
        return False

    return response.get('status_code') not in (0, None)


def _failed(response: Mapping) -> bool:
    """
    Whether a capture that need not carry a status says itself that no answer
    came: it was blocked, or its status_code is there and is 0 or None.
    """

    return bool(response.get('blocked')) or response.get('status_code', 200) in (0, None)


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
    the map raises `MissingInput`, so the dispatcher blocks it as untested
    rather than recording a clean result for work this executor never ran.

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
            raise MissingInput(f'no target captured for objective {objective.id!r}')

        if _failed(target) or not target.get('headers'):
            raise MissingInput(f'no response headers captured for objective {objective.id!r}')

        issues = headers.assess(
            target.get('url', ''),
            target.get('headers', {}),
            target.get('set_cookies'),
        )

        if not issues:
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, issues, _worst(issues))

    return execute


def _answer(response: Dict) -> Answer:
    """
    A captured response — ``{'status', 'headers', 'body'}`` — as an `Answer`.
    """

    body = response.get('body', b'')
    body = body if isinstance(body, bytes) else str(body).encode('utf-8')

    return Answer(
        status  = response.get('status'),
        headers = list((response.get('headers') or {}).items()),
        body    = body,
        size    = len(body),
    )


def access_probe(
    cases:        Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that proves broken object-level authorization (IDOR / BOLA)
    across two identities.

    For each objective it replays the resource as a second identity and asks
    Phantom's real access judge (`app.core.access.judge.judge`) whether that
    identity received the owner's own data. When it did — the judge returns
    ``same`` and the owner's answer held personal data — the objective is a
    high finding, with the judge's verdict written to the workspace as its
    evidence; when the second identity got its own or was refused, it is a
    clean no-finding. An objective with no case in the map, or whose owner or
    second identity got no answer to compare, raises `MissingInput`, so the dispatcher blocks it as untested rather than
    recording a clean result for a comparison this executor never ran.

    Args:
        cases: Each objective id mapped to a case — ``{'resource', 'owner',
            'other'}`` — where ``owner`` and ``other`` are the captured
            responses (``{'status', 'headers', 'body'}``) the owner and a
            second identity got for the same resource.
        evidence_dir: The workspace directory the verdicts are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        case = cases.get(objective.id)

        if case is None:
            raise MissingInput(f'no case captured for objective {objective.id!r}')

        owner_answer = _answer(case.get('owner') or {})
        owner        = read_content(owner_answer)
        other_answer = _answer(case.get('other') or {})
        other        = read_content(other_answer)

        if not usable(owner_answer, owner):
            raise MissingInput(f'the owner got no usable answer for objective {objective.id!r}, so there is nothing to compare with')

        verdict = judge(owner_answer, owner, other_answer, other)

        if verdict.verdict == 'failed':
            raise MissingInput(f'the second identity got no answer for objective {objective.id!r} ({verdict.reason})')

        exposed = verdict.verdict == 'same' and owner.personal

        if not exposed:
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, {
            'resource':   case.get('resource', objective.id),
            'verdict':    verdict.verdict,
            'reason':     verdict.reason,
            'similarity': verdict.similarity,
        }, 'high')

    return execute


DetectorHit = Tuple[str, Dict]
"""A confirmed detection: ``(severity, evidence)`` — the severity the finding
carries and the evidence dict written to the workspace."""

Decide = Callable[[Objective, Dict[str, str]], Optional[DetectorHit]]
"""The caller's decision for one objective: run a scanner's real verdict over
the objective's captured inputs and return a `DetectorHit` on a confirmed hit,
or None on a clean result."""


def detector_probe(decide: Decide, *, evidence_dir: Path) -> Executor:
    """
    The general seam that binds any of Phantom's pure scanner verdicts to the
    dispatcher.

    `header_scan`, `access_probe` and `sqli_error_probe` each wrap one real
    detector; this is the one contract for the rest of the family — XSS
    reflection, SSTI, path traversal, command / NoSQL / XPath injection, open
    redirect, XXE — so the whole attack surface is bound for the autonomous
    loop without a new dispatcher binding per bug class, once a runtime caller
    captures the inputs and drives the plan (none does yet). The caller supplies
    `decide`, which runs the real scanner verdict (`app.core.scanners.*`) over
    the objective's captured inputs and returns the severity and evidence on a
    confirmed hit, or None on a clean result. A hit completes the objective as
    a finding with its evidence written to the workspace; a None is a clean
    no-finding — so the dispatcher never stalls and never decides a bug class
    itself; the real detector does.

    `decide` returns None only for a clean result it actually checked. When it
    has no input to run the detector on, it must raise (`MissingInput` is the
    natural choice), so the dispatcher blocks the objective as untested rather
    than letting a coverage gap read as clean — the same contract the bundled
    executors follow.

    Args:
        decide: The per-objective verdict, closing over the captured inputs and
            the scanner function to run; None for a checked-clean result, a
            raise when it has nothing to check.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        hit = decide(objective, inputs)

        if hit is None:
            return StepResult(outcome=Outcome.NO_FINDING)

        severity, evidence = hit
        return _finding(evidence_dir, objective, evidence, severity)

    return execute


ErrorEngine = Callable[[str], Optional[str]]
"""An error-based injection oracle: given a response body, the backend engine
an error in it names (``MySQL``, ``MongoDB``, an XPath processor, …), or None
when no error surfaces. Phantom's `sqli`, `nosqli` and `xpathi` scanners each
expose one as ``error_engine``."""


def error_oracle_probe(
    engine:       ErrorEngine,
    responses:    Dict[str, Dict],
    *,
    family:       str,
    evidence_dir: Path,
    severity:     str = 'high',
) -> Executor:
    """
    The general binding for Phantom's error-based injection oracles.

    Several injection classes are confirmed the same way: a probe that breaks
    the backend's syntax (a value that closes a quote, an unbalanced operator)
    draws a backend error into the response, and a real oracle reads the body
    for the error signature. SQL, NoSQL and XPath injection each have such an
    oracle (`app.core.scanners.{sqli,nosqli,xpathi}.error_engine`), all with
    one shape — ``(body) -> engine name or None`` — so one binding serves the
    whole family: the concrete `sqli_error_probe`, `nosqli_error_probe` and
    `xpathi_error_probe` are thin closures over this.

    For each objective it reads the response the breaking probe drew and asks
    the injected oracle whether a backend error surfaced. When one does, the
    input is reaching the interpreter and the objective is a finding at the
    given severity, with the engine and the matched response written to the
    workspace as its evidence. A response with no error is a clean no-finding,
    and an objective with no response in the map raises `MissingInput`, so the
    dispatcher blocks it as untested rather than recording a clean result for a
    probe this executor never ran.

    Args:
        engine: The real error oracle to run over each body — one of the
            scanners' ``error_engine`` functions.
        responses: Each objective id mapped to the probe's response —
            ``{'url', 'body'}`` — captured inside scope.
        family: The injection class this oracle confirms (``'sql'``,
            ``'nosql'``, ``'xpath'``), recorded in the evidence.
        evidence_dir: The workspace directory the verdicts are written to.
        severity: The severity a confirmed error carries; defaults to
            ``'high'``, as reaching a backend interpreter does.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        response = responses.get(objective.id)

        if response is None:
            raise MissingInput(f'no response captured for objective {objective.id!r}')

        if _failed(response) or response.get('body') is None:
            raise MissingInput(f'the probe for objective {objective.id!r} got no response to read')

        named = engine(response['body'])

        if not named:
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, {
            'url':    response.get('url', objective.id),
            'engine': named,
            'family': family,
            'oracle': 'error-based',
        }, severity)

    return execute


def sqli_error_probe(
    responses:    Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms error-based SQL injection.

    The body names MySQL, PostgreSQL, SQLite, Oracle or the like when a
    quote-closing probe reaches the query. A concrete binding of
    `error_oracle_probe` over Phantom's real SQL-error oracle
    (`app.core.scanners.sqli.error_engine`); see that function for the full
    contract.

    Args:
        responses: Each objective id mapped to the probe's response —
            ``{'url', 'body'}`` — captured inside scope.
        evidence_dir: The workspace directory the verdicts are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return error_oracle_probe(sqli.error_engine, responses, family='sql', evidence_dir=evidence_dir)


def nosqli_error_probe(
    responses:    Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms error-based NoSQL injection.

    The body names MongoDB, a BSON parser or the like when an unbalanced
    operator reaches the datastore. A concrete binding of `error_oracle_probe`
    over Phantom's real NoSQL-error oracle
    (`app.core.scanners.nosqli.error_engine`); see that function for the full
    contract.

    Args:
        responses: Each objective id mapped to the probe's response —
            ``{'url', 'body'}`` — captured inside scope.
        evidence_dir: The workspace directory the verdicts are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return error_oracle_probe(nosqli.error_engine, responses, family='nosql', evidence_dir=evidence_dir)


def xpathi_error_probe(
    responses:    Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms error-based XPath / XQuery injection.

    The body names an XPath processor (libxml2, MSXML, a Saxon or Xalan
    engine) when a broken location step reaches the query. A concrete binding
    of `error_oracle_probe` over Phantom's real XPath-error oracle
    (`app.core.scanners.xpathi.error_engine`); see that function for the full
    contract.

    Args:
        responses: Each objective id mapped to the probe's response —
            ``{'url', 'body'}`` — captured inside scope.
        evidence_dir: The workspace directory the verdicts are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return error_oracle_probe(xpathi.error_engine, responses, family='xpath', evidence_dir=evidence_dir)


BaselineVerdict = Callable[[Dict, Dict], Optional[str]]
"""A differential injection verdict: given the baseline response and the probe
response, the evidence (an evaluated product, a disclosed file's platform) when
the probe shows what the baseline did not, or None when it did not. Phantom's
`ssti`, `traversal` and `phpi` scanners each expose one as ``verdict``."""


def baseline_verdict_probe(
    verdict:      BaselineVerdict,
    captures:     Dict[str, Dict],
    *,
    family:       str,
    severity:     str,
    evidence_dir: Path,
) -> Executor:
    """
    The general binding for Phantom's differential injection verdicts.

    Another family of injection classes is confirmed by comparison, not by an
    error string: a probe payload makes the backend *evaluate* something (a
    template expression, a PHP expression, a traversal path) and the oracle
    confirms it by finding in the probe response what the baseline — the same
    parameter with inert input — did not. Server-side template injection, PHP
    injection and path traversal each have such an oracle
    (`app.core.scanners.{ssti,phpi,traversal}.verdict`), all with one shape —
    ``(baseline, response) -> evidence or None`` — so one binding serves the
    family: the concrete `ssti_probe`, `phpi_probe` and `traversal_probe` are
    thin closures over this.

    For each objective it reads the baseline/probe pair captured inside scope
    and asks the injected oracle to compare them. When the oracle confirms, the
    objective is a finding at the given severity, with the oracle's evidence and
    the pair's url written to the workspace. A clean comparison is a no-finding,
    and an objective with no capture in the map raises `MissingInput`, so the
    dispatcher blocks it as untested rather than recording a clean result for a
    comparison this executor never ran.

    Args:
        verdict: The real differential oracle to run — one of the scanners'
            ``verdict`` functions.
        captures: Each objective id mapped to its pair — ``{'url', 'baseline',
            'response'}`` — where ``baseline`` and ``response`` are the captured
            responses (``{'status_code', 'body'}``) to the inert and probe
            inputs.
        family: The injection class this oracle confirms (``'ssti'``,
            ``'php'``, ``'traversal'``), recorded in the evidence.
        severity: The severity a confirmation carries (RCE classes are
            ``'critical'``; arbitrary file read is ``'high'``).
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        capture = captures.get(objective.id)

        if capture is None:
            raise MissingInput(f'no capture for objective {objective.id!r}')

        baseline = capture.get('baseline', {})
        response = capture.get('response', {})

        if not _responded(baseline) or not _responded(response):
            raise MissingInput(
                f'baseline/probe pair for objective {objective.id!r} is missing or failed; '
                'a differential verdict needs both sides answered'
            )

        evidence = verdict(baseline, response)

        if not evidence:
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, {
            'url':     capture.get('url', objective.id),
            'verdict': evidence,
            'family':  family,
            'oracle':  'baseline-diff',
        }, severity)

    return execute


def ssti_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms server-side template injection (RCE).

    The probe response shows the evaluated product a literal-text baseline did
    not, which means the parameter reaches a server-rendered template. A
    concrete binding of `baseline_verdict_probe` over Phantom's real SSTI
    oracle (`app.core.scanners.ssti.verdict`) at ``critical``; see that
    function for the full contract.

    Args:
        captures: Each objective id mapped to its pair — ``{'url', 'baseline',
            'response'}`` — captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return baseline_verdict_probe(ssti.verdict, captures, family='ssti', severity='critical', evidence_dir=evidence_dir)


def phpi_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms PHP code injection (RCE).

    The probe response shows the evaluated product a literal-text baseline did
    not, which means the parameter is evaluated as PHP. A concrete binding of
    `baseline_verdict_probe` over Phantom's real PHP-injection oracle
    (`app.core.scanners.phpi.verdict`) at ``critical``; see that function for
    the full contract.

    Args:
        captures: Each objective id mapped to its pair — ``{'url', 'baseline',
            'response'}`` — captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return baseline_verdict_probe(phpi.verdict, captures, family='php', severity='critical', evidence_dir=evidence_dir)


def traversal_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms path traversal (arbitrary file read).

    The probe response discloses a system file (a Unix or Windows signature)
    the baseline did not, which means the parameter reads an arbitrary path. A
    concrete binding of `baseline_verdict_probe` over Phantom's real traversal
    oracle (`app.core.scanners.traversal.verdict`) at ``high``; see that
    function for the full contract.

    Args:
        captures: Each objective id mapped to its pair — ``{'url', 'baseline',
            'response'}`` — captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return baseline_verdict_probe(traversal.verdict, captures, family='traversal', severity='high', evidence_dir=evidence_dir)


def ssrf_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms server-side request forgery to cloud metadata.

    The probe response carries a cloud-metadata listing (an IMDS marker such as
    ``ami-id`` or ``instance-id``) the baseline did not, which means the server
    fetched the metadata address on the attacker's behalf. A concrete binding
    of `baseline_verdict_probe` over Phantom's real SSRF metadata oracle
    (`app.core.scanners.ssrf.metadata_verdict`) at ``high`` — reaching the
    instance metadata service is the path to its credentials. See
    `baseline_verdict_probe` for the full contract.

    Args:
        captures: Each objective id mapped to its pair — ``{'url', 'baseline',
            'response'}`` — where ``response`` is the answer to a parameter
            pointed at the metadata address and ``baseline`` the answer to a
            benign URL, captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return baseline_verdict_probe(ssrf.metadata_verdict, captures, family='ssrf', severity='high', evidence_dir=evidence_dir)


# The oracles below confirm the same way — a marker shows (or a redirect lands)
# — but each takes its own extra input (the per-objective marker an injection
# probe planted, the request's own base url), so each binds concretely rather
# than through a shared seam.


def xxe_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms XML external-entity processing (XXE).

    An entity declared in the probe body names a marker; when the probe
    response carries the *expanded* marker the baseline did not, the parser
    resolved the external entity — the door to local-file read and SSRF. This
    runs Phantom's real XXE oracle (`app.core.scanners.xxe.verdict`) over each
    objective's baseline/probe pair and the marker the probe planted, writing a
    high finding with the marker as evidence on a hit. A clean pair is a
    no-finding, and an objective with no capture raises `MissingInput`, so the
    dispatcher blocks it as untested.

    Args:
        captures: Each objective id mapped to ``{'url', 'marker', 'baseline',
            'response'}`` — the expanded-entity marker the probe declared, and
            the captured responses (``{'status_code', 'body'}``) to the inert
            and probe bodies.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        capture = captures.get(objective.id)

        if capture is None:
            raise MissingInput(f'no capture for objective {objective.id!r}')

        baseline = capture.get('baseline', {})
        response = capture.get('response', {})

        if not _responded(baseline) or not _responded(response):
            raise MissingInput(
                f'baseline/probe pair for objective {objective.id!r} is missing or failed; '
                'an entity-expansion diff needs both sides answered'
            )

        if not capture.get('marker'):
            raise MissingInput(f'no marker captured for objective {objective.id!r}; there is nothing to look for')

        marker = xxe.verdict(baseline, response, capture['marker'])

        if not marker:
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, {
            'url':     capture.get('url', objective.id),
            'marker':  marker,
            'family':  'xxe',
            'oracle':  'entity-expansion',
        }, 'high')

    return execute


def cmdi_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms OS command injection (RCE).

    A command-injection probe plants a value whose shell evaluation collapses
    to a known marker (an arithmetic echo, a concatenation); when the response
    carries that marker, a shell ran the value. This runs Phantom's real
    command-injection oracle (`app.core.scanners.cmdi.verdict`) over each
    objective's response and the marker the probe planted, writing a critical
    finding with the marker as evidence on a hit. A response without the marker
    is a no-finding, and an objective with no capture raises `MissingInput`, so
    the dispatcher blocks it as untested.

    Args:
        captures: Each objective id mapped to ``{'url', 'marker', 'response'}``
            — the collapsed marker the probe expects and the captured response
            (``{'status_code', 'body'}``) to it.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        capture = captures.get(objective.id)

        if capture is None:
            raise MissingInput(f'no capture for objective {objective.id!r}')

        response = capture.get('response', {})

        if not _responded(response):
            raise MissingInput(
                f'response for objective {objective.id!r} is missing or failed; '
                'a marker-echo oracle needs a real response to read'
            )

        if not capture.get('marker'):
            raise MissingInput(f'no marker captured for objective {objective.id!r}; there is nothing to look for')

        marker = cmdi.verdict(response, capture['marker'])

        if not marker:
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, {
            'url':     capture.get('url', objective.id),
            'marker':  marker,
            'family':  'command',
            'oracle':  'marker-echo',
        }, 'critical')

    return execute


def redirect_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms an open redirect.

    A redirect probe points a parameter at a canary host; when the response is
    a redirect whose resolved location lands on that host, the parameter
    controls the redirect target. This runs Phantom's real open-redirect oracle
    (`app.core.scanners.redirect.verdict`) over each objective's response and
    the request's own address (to resolve a relative ``Location``), writing a
    medium finding with the canary host as evidence on a hit. A response that
    does not land on the canary is a no-finding, and an objective with no
    capture raises `MissingInput`, so the dispatcher blocks it as untested.

    Args:
        captures: Each objective id mapped to ``{'base_url', 'response'}`` —
            the request's own address and the captured response
            (``{'status_code', 'headers', 'url'}``) to the canary value.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        capture = captures.get(objective.id)

        if capture is None:
            raise MissingInput(f'no capture for objective {objective.id!r}')

        base_url = capture.get('base_url', objective.id)
        response = capture.get('response', {})

        if not _responded(response):
            raise MissingInput(
                f'response for objective {objective.id!r} is missing or failed; '
                'an open-redirect oracle needs a real response to read'
            )

        if not redirect.verdict(base_url, response):
            return StepResult(outcome=Outcome.NO_FINDING)

        return _finding(evidence_dir, objective, {
            'url':     base_url,
            'canary':  redirect.CANARY_HOST,
            'family':  'open-redirect',
            'oracle':  'canary-host',
        }, 'medium')

    return execute


AnswersVerdict = Callable[[Dict, Dict, str], Optional[Tuple[str, str]]]
"""A differential injection verdict read across a set of probe answers: given
the baseline response, a map of each probe's response by label, and the
parameter's own value, the ``(technique, detail)`` it confirmed — ``'error'``
with the engine, or ``'boolean'`` with the reading — or None. Phantom's `sqli`,
`nosqli` and `xpathi` scanners each expose one as ``verdict``."""


def answers_verdict_probe(
    verdict:      AnswersVerdict,
    captures:     Dict[str, Dict],
    *,
    family:       str,
    severity:     str,
    evidence_dir: Path,
    engine:       Optional[ErrorEngine] = None,
) -> Executor:
    """
    The general binding for Phantom's answers-map injection verdicts.

    The deepest injection confirmation reads a *set* of probe answers at once:
    a value that breaks the syntax, one that keeps it balanced, and a
    true/false pair, compared against the baseline — so the oracle can confirm
    either by a backend error or, when the backend swallows errors, by the page
    turning on an always-true versus always-false condition (blind / boolean).
    SQL, NoSQL and XPath injection each have such an oracle
    (`app.core.scanners.{sqli,nosqli,xpathi}.verdict`), all with one shape —
    ``(baseline, answers, value) -> (technique, detail) or None`` — so one
    binding serves the family: the concrete `sqli_probe`, `nosqli_probe` and
    `xpathi_probe` are thin closures over this.

    For each objective it reads the baseline, the labelled answers and the
    parameter's own value captured inside scope and asks the injected oracle to
    judge them. On a verdict the objective is a finding at the given severity,
    with the technique and its detail written to the workspace — a finding
    confirmed by the answers that did arrive stands even if another probe
    failed. A None is a clean no-finding only when every probe answer landed;
    a None with any probe answer missing or failed, or without the true/false
    pair, raises `MissingInput`, since the differential comparison was not fully
    run and must not read as clean. The same holds when the baseline already
    shows a backend error: the oracles decide nothing against such a page.
    An objective with no capture, no baseline, or no answers at all likewise
    raises `MissingInput`, so the dispatcher blocks it as untested rather than
    recording a clean result for a comparison this executor never ran.

    Args:
        verdict: The real answers-map oracle to run — one of the scanners'
            ``verdict`` functions.
        captures: Each objective id mapped to ``{'url', 'baseline', 'answers',
            'value'}`` — the baseline response, each probe's response by label
            (``break``/``true``/``false``/…, per the scanner), and the
            parameter's own value to strip from bodies.
        family: The injection class this oracle confirms (``'sql'``,
            ``'nosql'``, ``'xpath'``), recorded in the evidence.
        severity: The severity a confirmation carries; reaching the query is
            ``'high'``.
        evidence_dir: The workspace directory the findings are written to.
        engine: The scanner's ``error_engine``, to tell a baseline that shows a
            backend error already.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    evidence_dir.mkdir(parents=True, exist_ok=True)

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        capture = captures.get(objective.id)

        if capture is None:
            raise MissingInput(f'no capture for objective {objective.id!r}')

        baseline = capture.get('baseline', {})
        answers  = capture.get('answers', {})

        if not _responded(baseline) or not isinstance(answers, Mapping) or not answers:
            raise MissingInput(
                f'baseline/answers for objective {objective.id!r} are missing or failed; '
                'a differential verdict needs the baseline and its probe answers'
            )

        confirmed = verdict(baseline, answers, capture.get('value', ''))

        if confirmed:
            technique, detail = confirmed
            return _finding(evidence_dir, objective, {
                'url':       capture.get('url', objective.id),
                'technique': technique,
                'detail':    detail,
                'family':    family,
                'oracle':    'answers-diff',
            }, severity)

        # No finding is clean only if every probe answer actually landed. If any
        # answer is missing or failed, the always-true/always-false comparison
        # was not fully run, so this objective is untested — not clean.
        if not {'true', 'false'} <= answers.keys() or not all(_responded(answer) for answer in answers.values()):
            raise MissingInput(
                f'answers for objective {objective.id!r} are incomplete; a clean differential '
                'verdict needs every probe answer, and at least one is missing or failed'
            )

        if engine is not None and engine(str(baseline.get('body') or '')):
            raise MissingInput(f'the baseline for objective {objective.id!r} already shows a backend error, so nothing can be told from it')

        return StepResult(outcome=Outcome.NO_FINDING)

    return execute


def sqli_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms SQL injection by its full answers-map oracle.

    Confirms either by a database error (a quote-closing probe) or, blind, by
    the page turning on an always-true versus always-false condition. A
    concrete binding of `answers_verdict_probe` over Phantom's real SQLi oracle
    (`app.core.scanners.sqli.verdict`) at ``high`` — the broader sibling of
    `sqli_error_probe`, which reads only a single error response. See
    `answers_verdict_probe` for the full contract.

    Args:
        captures: Each objective id mapped to ``{'url', 'baseline', 'answers',
            'value'}`` captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return answers_verdict_probe(sqli.verdict, captures, family='sql', severity='high', evidence_dir=evidence_dir, engine=sqli.error_engine)


def nosqli_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms NoSQL injection by its full answers-map oracle.

    Confirms either by a datastore error or, blind, by an always-match
    operator answering as the field's own value while a match-nothing operator
    differs. A concrete binding of `answers_verdict_probe` over Phantom's real
    NoSQL oracle (`app.core.scanners.nosqli.verdict`) at ``high`` — the broader
    sibling of `nosqli_error_probe`. See `answers_verdict_probe` for the full
    contract.

    Args:
        captures: Each objective id mapped to ``{'url', 'baseline', 'answers',
            'value'}`` captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return answers_verdict_probe(nosqli.verdict, captures, family='nosql', severity='high', evidence_dir=evidence_dir, engine=nosqli.error_engine)


def xpathi_probe(
    captures:     Dict[str, Dict],
    *,
    evidence_dir: Path,
) -> Executor:
    """
    An executor that confirms XPath injection by its full answers-map oracle.

    Confirms either by an XPath-processor error or, blind, by the page turning
    on an always-true versus always-false XPath condition. A concrete binding
    of `answers_verdict_probe` over Phantom's real XPath oracle
    (`app.core.scanners.xpathi.verdict`) at ``high`` — the broader sibling of
    `xpathi_error_probe`. See `answers_verdict_probe` for the full contract.

    Args:
        captures: Each objective id mapped to ``{'url', 'baseline', 'answers',
            'value'}`` captured inside scope.
        evidence_dir: The workspace directory the findings are written to.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).
    """

    return answers_verdict_probe(xpathi.verdict, captures, family='xpath', severity='high', evidence_dir=evidence_dir, engine=xpathi.error_engine)


@dataclass(frozen=True)
class AgentBrief:
    """
    What an LLM agent needs to pursue one objective.

    The dispatcher knows the graph; the agent knows how to hack. This brief is
    the handover between them: the objective to prove and the won state it
    starts from. It names the plan's internal types nowhere, so an agent
    harness can be written against it without importing the plan.

    Attributes:
        objective: The objective's stable id.
        title: What to achieve, in a line.
        phase: The kill-chain phase it belongs to, when tagged.
        won_state: The facts that already hold, as fact id to evidence path —
            a credential, token or session an earlier objective proved and
            that this one may build on.
    """

    objective: str
    title:     str
    phase:     Optional[str] = None
    won_state: Dict[str, str] = field(default_factory=dict)


# An agent loop is handed a brief and returns what it proved, as a StepResult
# (finding, no-finding or objective-met, with evidence, severity and any facts
# it produced). It runs inside the engagement's scope and rules with whatever
# tools it has; this adapter neither chooses nor runs those tools.
AgentRun = Callable[[AgentBrief], Optional[StepResult]]


def agent_executor(run: AgentRun) -> Executor:
    """
    Drive objectives with an LLM agent.

    This is the seam between the dispatcher and an autonomous agent made
    concrete: for each objective it builds an `AgentBrief` — the objective and
    the won state it carries — hands it to the injected agent loop, and
    returns what the agent proved for the dispatcher to fold back in. The agent
    loop (an Autopilot turn, a provider harness) is the caller's; this adapter
    only translates, so the plan stays free of any agent runtime and the agent
    stays free of the plan's types.

    An agent that returns nothing — it could not make progress on the
    objective — blocks the objective (`NoProgress`), so the dispatcher can
    replan or escalate rather than recording work nobody tested as a clean
    no-finding. An agent that did test the objective and found nothing proven
    says so explicitly with ``StepResult(outcome=NO_FINDING)``, which completes
    cleanly. A proven outcome without evidence is still refused downstream, as
    for any executor: the agent must bring its proof.

    Args:
        run: The agent loop; given a brief, it returns the StepResult it
            proved (a NO_FINDING when it checked and found nothing), or None
            when it got nowhere.

    Returns:
        An executor for `drive` (or, wrapped, for `drive_async`).

    Raises:
        NoProgress: When the agent returns None; the dispatcher blocks the
            objective rather than completing it.
    """

    def execute(objective: Objective, inputs: Dict[str, str]) -> StepResult:
        brief = AgentBrief(
            objective = objective.id,
            title     = objective.title,
            phase     = objective.phase,
            won_state = dict(inputs),
        )

        result = run(brief)

        if result is None:
            raise NoProgress(f'agent made no progress on {objective.id}')

        return result

    return execute
