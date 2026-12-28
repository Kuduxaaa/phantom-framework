"""
Scan schemas.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints

from app.core.pacing import MAX_RATE
from app.models import ScanStatus, ScanType, Severity
from app.schemas.common import ReadSchema, Schema, UTCDateTime


EngineName = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r'^[a-z][a-z0-9_]*$')]

HeaderName = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=r'^[A-Za-z0-9!#$%&\'*+.^_`|~-]+$')]

HeaderValue = Annotated[str, StringConstraints(max_length=8192)]


class CrawlOptions(Schema):
    """
    Options for the crawler engine. `api_metadata` also asks at the usual
    locations for an API description (`/openapi.json`, `/swagger.json`,
    `/v3/api-docs`) and for `/robots.txt` and `/sitemap.xml`, and follows
    the addresses they name. `browser`
    also opens up to `browser_pages` pages in a headless browser, for the
    addresses that exist only once their JavaScript has run. `menus`
    posts the choices of a form that is only a menu, to read the pages
    it opens; on by default, so the crawler reaches a site's deeper pages
    on its own. Turn it off and no form is ever sent by the crawler.
    `historical` also starts from the addresses the host's most recent
    finished recon run found in a public web archive, reaching pages
    nothing on the live site still links to.
    """

    depth:         int = Field(default=3, ge=0, le=10)
    max_pages:     int = Field(default=100, ge=1, le=5000)
    api_metadata:  bool = True
    browser:       bool = False
    browser_pages: int = Field(default=15, ge=1, le=100)
    menus:         bool = True
    historical:    bool = True


class SignatureOptions(Schema):
    """
    Which signatures the signature engine runs; empty lists mean all active.

    `selection` is `smart` by default: signatures written for a product
    the site does not run (WordPress, Joomla and a few more) are left out,
    and the scan says how many (`app/core/scanners/selection.py`). `all`
    runs every one. A scan that names its signatures by `ids` runs them all.
    """

    ids:        List[Annotated[str, StringConstraints(max_length=100)]] = Field(default_factory=list, max_length=1000)
    tags:       List[Annotated[str, StringConstraints(max_length=100)]] = Field(default_factory=list, max_length=100)
    severities: List[Severity] = Field(default_factory=list)
    selection:  Literal['smart', 'all'] = 'smart'


class AccessOptions(Schema):
    """
    Whether a scan ends by replaying captured requests as the workspace's
    other accounts to look for broken access control.
    """

    enabled: bool = True


class HttpOptions(Schema):
    """
    HTTP behaviour shared by all engines in a scan.

    `session_profile_id` signs every request in as one of the workspace's
    session accounts (its headers and cookie jar, applied like in
    Repeater); `headers` are added on top. `requests_per_second` spaces out
    what every stage sends; None sends as fast as `concurrency` allows.
    """

    concurrency:      int = Field(default=10, ge=1, le=200)
    requests_per_second: Optional[int] = Field(default=None, ge=1, le=MAX_RATE)
    timeout:          int = Field(default=15, ge=1, le=300)
    follow_redirects: bool = True
    record_history:   bool = True
    headers:          Dict[HeaderName, HeaderValue] = Field(default_factory=dict, max_length=50)
    session_profile_id: Optional[int] = Field(default=None, ge=1)


class ResearchOptions(Schema):
    """
    How far the research stage may go: requests to the target, minutes of
    work (waiting for the user does not count) and model tokens.
    `unattended` approves the research's own data-changing test requests
    without asking, so a scan can run while nobody is watching; scope, the
    engagement rules and the emergency stop still apply to every one.
    `objective` points the research at one thing to look for (an access
    boundary, a class of bug, an area of the site), so it hunts toward a
    goal instead of casting about; it steers which hypotheses are formed
    and tested, never how a proof is judged, and is empty for an
    open-ended scan.
    """

    max_requests: int = Field(default=200, ge=20, le=5000)
    max_minutes:  int = Field(default=45, ge=1, le=1440)
    max_tokens:   int = Field(default=1_000_000, ge=10_000, le=50_000_000)
    unattended:   bool = False
    objective:    Optional[str] = Field(default=None, max_length=2000, description='What to look for, in a sentence or two; empty for an open-ended scan.')


class ScanConfig(Schema):
    """
    Full configuration of a scan pipeline. `research` is a stage to ask
    for, since it spends model tokens.
    """

    engines:    List[EngineName] = Field(default_factory=lambda: ['crawler', 'reflection', 'headers', 'injection', 'nosqli', 'redirect', 'traversal', 'ssti', 'cmdi', 'phpi', 'xpathi', 'xxe', 'ssrf', 'signature'], min_length=1, max_length=20)
    crawl:      CrawlOptions = Field(default_factory=CrawlOptions)
    signatures: SignatureOptions = Field(default_factory=SignatureOptions)
    http:       HttpOptions = Field(default_factory=HttpOptions)
    access:     AccessOptions = Field(default_factory=AccessOptions)
    research:   ResearchOptions = Field(default_factory=ResearchOptions)


class ScanCreate(Schema):
    """
    Payload for starting a scan. `environment_id` runs it in an approved
    private execution environment instead of this workstation.
    """

    target_id: int
    url:       Optional[Annotated[str, StringConstraints(max_length=2048)]] = None
    config:    ScanConfig = Field(default_factory=ScanConfig)
    environment_id: Optional[int] = Field(default=None, ge=1)


class ScanRerun(Schema):
    """
    Changes for a repeated scan. `headers`, when given, replaces the extra
    headers the scan had; `menus` and `max_pages` replace the crawl
    settings of the same name.
    """

    headers:   Optional[Dict[HeaderName, HeaderValue]] = Field(default=None, max_length=50)
    menus:     Optional[bool] = None
    max_pages: Optional[int] = Field(default=None, ge=1, le=5000)


class ScanSession(Schema):
    """
    Session headers for a scan under way, such as a `Cookie`. Each
    replaces the one of the same name the scan had; the others stay.
    """

    headers: Dict[HeaderName, HeaderValue] = Field(min_length=1, max_length=50)


class ScanRead(ReadSchema):
    """
    Scan as returned by the API.
    """

    id:                int
    target_id:         int
    target_identifier: Optional[str] = None
    scan_type:         ScanType
    status:            ScanStatus
    config:            Dict[str, Any] = Field(default_factory=dict)
    result_summary:    Dict[str, Any] = Field(default_factory=dict)
    error_message:     Optional[str] = None
    findings_count:    int = 0
    environment_id:    Optional[int] = None
    started_at:        Optional[UTCDateTime] = None
    completed_at:      Optional[UTCDateTime] = None
    duration_seconds:  Optional[int] = None
    created_at:        Optional[UTCDateTime] = None

    @classmethod
    def from_entity(cls, scan: Any) -> 'ScanRead':
        """
        Build the representation of a scan whose target is loaded.

        The stored log and traffic are omitted from `result_summary`; they
        have endpoints of their own.

        Args:
            scan: Scan entity.

        Returns:
            API representation.
        """

        summary = {key: value for key, value in (scan.result_summary or {}).items() if key not in ('log', 'traffic')}
        coverage = scan.coverage()
        if coverage is not None:
            summary['coverage'] = coverage
        identifier = scan.target.identifier if scan.target is not None else None

        return cls.model_validate(scan).model_copy(update={
            'result_summary':    summary,
            'target_identifier': identifier,
        })


class ScanLogLine(ReadSchema):
    """
    One line of a scan's activity log.
    """

    ts:    float
    level: str
    text:  str


class ScanDetail(ScanRead):
    """
    Scan with its activity log and live progress.
    """

    log:      List[ScanLogLine] = Field(default_factory=list)
    progress: Dict[str, Any] = Field(default_factory=dict)


class SentRequest(ReadSchema):
    """
    A request a scan sent. `flow_id` is its place in the history, when it
    was recorded there. One read back from the history does not know its
    `stage`.
    """

    n:           int
    ts:          float
    stage:       str
    method:      str
    url:         str
    status:      Optional[int] = None
    duration_ms: int = 0
    size:        int = 0
    flow_id:     Optional[int] = None


class SitePage(ReadSchema):
    """
    An address of the site that answered, with the parameters it was seen
    with and the stage that found it.
    """

    url:    str
    status: Optional[int] = None
    mime:   str = ''
    hits:   int = 0
    params: List[str] = Field(default_factory=list)
    stage:  str = ''


class ScanTrafficRead(ReadSchema):
    """
    What a scan sent: how many requests, the last of them, and the site as
    it was found.
    """

    sent:     int = 0
    requests: List[SentRequest] = Field(default_factory=list)
    pages:    List[SitePage] = Field(default_factory=list)


class EngineInfo(ReadSchema):
    """
    A scan engine available in this installation.
    """

    name:        str
    title:       str
    description: str
    consumes:    List[str]
    produces:    List[str]


class ComparedIssue(BaseModel):
    title:      Optional[str] = None
    severity:   Optional[str] = None
    url:        Optional[str] = None
    finding_id: Optional[int] = None


class ScanComparison(BaseModel):
    """
    What a scan observed against another scan of the same target: issues
    new in it, still present, and no longer observed. `partial` limits the
    comparison to observations when the current scan has incomplete coverage.
    """

    scan_id:    int
    other_id:   Optional[int] = None
    new:        List[ComparedIssue] = Field(default_factory=list)
    persisting: List[ComparedIssue] = Field(default_factory=list)
    gone:       List[ComparedIssue] = Field(default_factory=list)
    partial:    bool = False


class ScheduleCreate(Schema):
    """
    Repeat a scan every `every_hours` (1 to 720). The first run is due
    after `first_in_minutes`, or one interval from now.
    """

    target_id:        int
    name:             Optional[Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]] = None
    url:              Optional[Annotated[str, StringConstraints(max_length=2048)]] = None
    config:           ScanConfig = Field(default_factory=ScanConfig)
    every_hours:      int = Field(ge=1, le=720)
    first_in_minutes: Optional[int] = Field(default=None, ge=0, le=43_200)


class ScheduleUpdate(Schema):
    name:        Optional[Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]] = None
    every_hours: Optional[int] = Field(default=None, ge=1, le=720)
    enabled:     Optional[bool] = None


class ScheduleRead(ReadSchema):
    """
    A schedule with its next run and the last run's scan and outcome
    (`started`, `refused` with the reason, or `skipped` while the
    previous scan still runs).
    """

    id:           int
    target_id:    int
    name:         str
    url:          Optional[str] = None
    config:       Dict[str, Any] = Field(default_factory=dict)
    every_hours:  int
    enabled:      bool
    next_run_at:  Optional[UTCDateTime] = None
    last_run_at:  Optional[UTCDateTime] = None
    last_scan_id: Optional[int] = None
    last_outcome: Optional[str] = None
    last_message: Optional[str] = None
    created_at:   Optional[UTCDateTime] = None


class ScanRetention(Schema):
    """
    How long finished scans are kept: forever when `days` is None,
    otherwise `days` after they ended, always keeping the newest
    `keep_latest` of each target.
    """

    days:        Optional[int] = Field(default=None, ge=1, le=3650)
    keep_latest: int = Field(default=3, ge=0, le=100)
