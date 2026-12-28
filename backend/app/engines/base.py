"""
Engine contract.

An engine is one stage of a scan pipeline. Engines communicate only through
the ScanContext: they read artifacts produced by earlier stages (for example
`endpoints` from the crawler), publish their own artifacts, log activity,
report progress and report findings. They never touch the database or the
event bus directly; the scan runner translates context calls into
persistence and realtime events. This keeps engines testable and lets them
run on remote workers later.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, ClassVar, Dict, List, Optional, Tuple

from app.engines.http import ScopedHTTPClient


LogSink = Callable[[str, str], Awaitable[None]]

ProgressSink = Callable[[str, int, int], Awaitable[None]]

FindingSink = Callable[['FindingReport'], Awaitable[Optional[int]]]


@dataclass(frozen=True)
class FindingReport:
    """
    A finding reported by an engine.

    Attributes:
        title: Short description of the issue.
        severity: info | low | medium | high | critical.
        affected_url: URL where the issue was observed.
        signature_pk: Primary key of the signature that matched, if any.
        description: Longer explanation.
        remediation: Suggested fix.
        affected_parameter: Vulnerable parameter, if known.
        cwe_id: CWE identifier.
        evidence: Structured evidence (requests, matches, extracted values,
            and the signature's known limitations).
        confidence: How sure the signature is (tentative, firm, certain).
    """

    title:              str
    severity:           str
    affected_url:       Optional[str] = None
    signature_pk:       Optional[int] = None
    description:        Optional[str] = None
    remediation:        Optional[str] = None
    affected_parameter: Optional[str] = None
    cwe_id:             Optional[str] = None
    evidence:           Dict[str, Any] = field(default_factory=dict)
    confidence:         Optional[str] = None


@dataclass
class ScanContext:
    """
    Shared state of one scan pipeline execution.

    Attributes:
        scan_id: Scan primary key.
        base_url: URL the scan starts from.
        config: Validated scan configuration (ScanConfig as a dict).
        http: Scope-enforcing HTTP client shared by all engines.
        inputs: Read-only inputs prepared by the runner (e.g. signatures).
        artifacts: Data published by engines for later stages.
    """

    scan_id:   int
    base_url:  str
    config:    Dict[str, Any]
    http:      ScopedHTTPClient
    inputs:    Dict[str, Any] = field(default_factory=dict)
    artifacts: Dict[str, List[Any]] = field(default_factory=dict)

    on_log:      Optional[LogSink] = None
    on_progress: Optional[ProgressSink] = None
    on_finding:  Optional[FindingSink] = None

    async def log(self, text: str, level: str = 'info') -> None:
        """
        Append a line to the scan's activity log.

        Args:
            text: Message.
            level: info | warn | error | finding.
        """

        if self.on_log is not None:
            await self.on_log(level, text)

    async def progress(self, stage: str, done: int, total: int) -> None:
        """
        Report progress of the current stage.

        Args:
            stage: Engine name.
            done: Units completed.
            total: Units planned.
        """

        if self.on_progress is not None:
            await self.on_progress(stage, done, total)

    async def report(self, finding: FindingReport) -> Optional[int]:
        """
        Report a finding.

        Args:
            finding: Finding produced by an engine.

        Returns:
            The id it is recorded under, or None when it is not (the user
            dismissed it before).
        """

        return await self.on_finding(finding) if self.on_finding is not None else None

    def publish(self, kind: str, items: List[Any]) -> None:
        """
        Publish artifacts for later pipeline stages.

        Args:
            kind: Artifact kind, e.g. 'endpoints'.
            items: Artifacts to append.
        """

        self.artifacts.setdefault(kind, []).extend(items)

    def consume(self, kind: str) -> List[Any]:
        """
        Read artifacts published by earlier stages.

        Args:
            kind: Artifact kind.

        Returns:
            Artifacts of that kind (empty if none).
        """

        return list(self.artifacts.get(kind, []))

    def cookies(self) -> List[Tuple[str, str]]:
        """
        `(name, value)` pairs the scan's HTTP client currently carries
        in its session jar, so an engine can test a cookie's value the
        same way it tests a parameter's. Empty for an `http` that
        tracks no session cookies (most test doubles).
        """

        jar = getattr(self.http, 'session_cookies', None)

        return [(cookie.name, cookie.value) for cookie in jar.jar] if jar is not None else []


class Engine(ABC):
    """
    Base class for scan engines.

    Subclasses declare metadata as class variables and implement `run`.

    Attributes:
        name: Unique machine name used in scan configs.
        title: Human readable name.
        description: What the engine does.
        consumes: Artifact kinds the engine can use from earlier stages.
        produces: Artifact kinds the engine publishes.
    """

    name:        ClassVar[str]
    title:       ClassVar[str]
    description: ClassVar[str]
    consumes:    ClassVar[Tuple[str, ...]] = ()
    produces:    ClassVar[Tuple[str, ...]] = ()

    @abstractmethod
    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Execute the engine.

        Args:
            context: Shared scan context.

        Returns:
            Summary counters merged into the scan's result summary.
        """
