"""
Sync, import and graph schemas of the asset inventory.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, StringConstraints
from typing_extensions import Annotated

from app.core.assets.limits import MAX_IMPORT_BYTES
from app.schemas.assets.fields import ImportFormat
from app.schemas.common import ReadSchema, Schema, UTCDateTime


class SyncResult(BaseModel):
    """
    What one sync or rebuild did (counts only).

    Attributes:
        rebuild: The derived evidence was recomputed from scratch.
        flows_read: Flows read in this call.
        flow_watermark: Highest flow id read so far.
        pending_flows: Flows still past the watermark (call again).
        records_read: Targets, scans and findings read.
        created: New assets.
        created_by_type: New assets per type.
        observed: New observations.
        relations_created: New edges.
        removed: Assets whose evidence is gone (rebuild only).
        restored: Assets whose evidence came back.
        skipped_limit: Assets not created because a bound was reached.
        pruned_relations: Edges to deleted findings or targets dropped.
        rescoped: Assets whose scope state changed.
        duration_ms: Time taken.
    """

    rebuild:           bool = False
    flows_read:        int = 0
    flow_watermark:    int = 0
    pending_flows:     int = 0
    records_read:      Dict[str, int] = {}
    created:           int = 0
    created_by_type:   Dict[str, int] = {}
    observed:          int = 0
    relations_created: int = 0
    removed:           int = 0
    restored:          int = 0
    skipped_limit:     int = 0
    pruned_relations:  int = 0
    rescoped:          int = 0
    duration_ms:       int = 0
    synced_at:         Optional[UTCDateTime] = None


class ImportRequest(Schema):
    """
    An inventory to import as text: CSV, JSON, an OpenAPI / Swagger
    description (JSON or YAML), a GraphQL introspection result, DNS
    zone records or nmap XML. `dry_run` (the default) parses and
    previews without saving. `base_url` is the API's absolute URL when
    the description has none, and the endpoint URL for GraphQL.
    """

    format:   ImportFormat
    content:  Annotated[str, StringConstraints(min_length=1, max_length=MAX_IMPORT_BYTES)]
    dry_run:  bool = True
    review:   Optional[Annotated[str, StringConstraints(pattern=r'^(discovered|accepted)$')]] = None
    base_url: Optional[Annotated[str, StringConstraints(max_length=2048)]] = None


class ImportPreviewRow(BaseModel):
    """
    One asset an import names.
    """

    row:    Optional[int] = None
    type:   str
    value:  str
    key:    str
    exists: bool


class ImportResult(BaseModel):
    """
    Outcome of an import or its dry run.

    Attributes:
        rows: Data rows (CSV / JSON), records (DNS), hosts (nmap) or
            operations (OpenAPI) read.
        valid: Rows that describe an asset.
        assets: Distinct assets named, implied parents included.
        created: New assets (0 in a dry run).
        existing: Named assets already in the inventory.
        relations: Edges named.
        errors: Skipped rows with the reason (bounded).
        error_count: Every skipped row.
        preview: The first assets named.
        api: The described API (OpenAPI and GraphQL).
        batch: Source reference of the import's observations.
    """

    dry_run:     bool
    format:      str
    rows:        int
    valid:       int
    assets:      int
    created:     int = 0
    existing:    int
    relations:   int
    errors:      List[Dict[str, Any]] = []
    error_count: int = 0
    preview:     List[ImportPreviewRow] = []
    api:         Optional[Dict[str, Any]] = None
    batch:       Optional[str] = None


class GraphNode(BaseModel):
    """
    One node: an asset, a finding or a target. Asset nodes carry their
    type, review, scope, active flag, confidence and finding count;
    finding nodes severity and status; `missing` marks a peer that is
    gone. `level` and `group` are layout hints.
    """

    id:            str
    kind:          str
    object_id:     int
    label:         str
    level:         int
    group:         Optional[str] = None
    type:          Optional[str] = None
    review:        Optional[str] = None
    scope:         Optional[str] = None
    active:        Optional[bool] = None
    confidence:    Optional[float] = None
    finding_count: Optional[int] = None
    degree:        Optional[int] = None
    severity:      Optional[str] = None
    status:        Optional[str] = None
    missing:       bool = False


class GraphEdge(BaseModel):
    """
    One directed edge with its provenance.
    """

    id:                str
    source:            str
    target:            str
    relation:          str
    origin:            str
    sources:           Dict[str, int] = {}
    confidence:        float
    observation_count: int
    first_seen_at:     UTCDateTime
    last_seen_at:      UTCDateTime
    details:           Dict[str, Any] = {}


class GraphGroup(BaseModel):
    """
    A cluster hint: nodes sharing a registrable domain (or a type).
    """

    id:         str
    label:      str
    node_count: int


class GraphRead(BaseModel):
    """
    A bounded part of the asset graph. `truncated` says the node or edge
    budget cut it; `omitted_edges` counts edges left out for that reason.
    """

    focus:         Optional[str] = None
    depth:         int = 0
    nodes:         List[GraphNode]
    edges:         List[GraphEdge]
    groups:        List[GraphGroup]
    truncated:     bool = False
    omitted_edges: int = 0
    node_limit:    int


class ResolveRequest(Schema):
    """
    Names to resolve; omit `names` to resolve every in-scope domain and
    subdomain of the workspace (at most 200).
    """

    names: Optional[List[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]]] = Field(default=None, max_length=200)


class ResolveResult(ReadSchema):
    """
    What a resolution found.

    Attributes:
        resolved: Names with at least one address.
        failed: Names that did not resolve.
        records: Zone records written from the answers.
        imported: The import of those records, or None when nothing
            resolved.
    """

    resolved: List[str]
    failed:   List[str]
    records:  List[str]
    imported: Optional[ImportResult] = None


class IntrospectRequest(Schema):
    """
    The GraphQL endpoint to ask for its schema.
    """

    url: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2048)]


class IntrospectResult(ReadSchema):
    """
    What introspection found.

    Attributes:
        flow_id: The recorded exchange.
        status_code: The answer's status.
        imported: The schema's import, or None.
        reason: Why nothing was imported, or None.
    """

    flow_id:     int
    status_code: Optional[int] = None
    imported:    Optional[ImportResult] = None
    reason:      Optional[str] = None


class ScriptAnalysis(ReadSchema):
    """
    What reading the captured scripts found.

    Attributes:
        scripts: Scripts read from history.
        endpoints: Endpoints they named.
        created: Assets added.
    """

    scripts:   int
    endpoints: int
    created:   int


class SubdomainRequest(Schema):
    """
    Domains to search; omit to search every in-scope domain of the workspace
    (at most 5).
    """

    domains: Optional[List[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]]] = Field(default=None, max_length=5)


class SubdomainResult(ReadSchema):
    """
    What Find subdomains found.

    Attributes:
        domains: Domains searched.
        tried: Names asked.
        found: Names that resolved.
        wildcard: Domains skipped because every name resolves.
        imported: The import of the answers, or None.
    """

    domains:  List[str]
    tried:    int
    found:    List[str]
    wildcard: List[str]
    imported: Optional[ImportResult] = None


class PortScanRequest(Schema):
    """
    Hosts to scan; omit to scan the workspace's in-scope hosts (at most 10).
    """

    hosts: Optional[List[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]]] = Field(default=None, max_length=10)


class PortSkip(ReadSchema):
    host:   str
    reason: str


class PortScanResult(ReadSchema):
    """
    What a port scan found.

    Attributes:
        scanned: Hosts scanned.
        open: Open ports, over all hosts.
        ports: Ports tried on each host.
        skipped: Hosts not scanned and why.
        imported: The import of the open ports, or None.
    """

    scanned:  List[str]
    open:     int
    ports:    int
    skipped:  List[PortSkip]
    imported: Optional[ImportResult] = None


class ProbeRequest(Schema):
    """
    Hosts to probe; omit to probe the workspace's in-scope hosts (at most 20).
    """

    hosts: Optional[List[Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253)]]] = Field(default=None, max_length=20)


class ProbeAnswer(ReadSchema):
    host:   str
    url:    str
    status: int


class ProbeResult(ReadSchema):
    """
    What probing reached, and the sync that read the answers.
    """

    answered: List[ProbeAnswer]
    failed:   List[PortSkip]
    synced:   SyncResult


class CertificateRead(ReadSchema):
    host:      str
    port:      int
    subject:   str
    issuer:    str
    not_after: str
    names:     List[str]


class CertificateResult(ReadSchema):
    """
    Certificates read, hosts skipped and why, assets created.
    """

    certificates: List[CertificateRead]
    skipped:      List[PortSkip]
    created:      int


class WebSocketRead(ReadSchema):
    """
    A path that upgraded to a WebSocket.
    """

    host:     str
    url:      str
    protocol: Optional[str] = None


class WebSocketResult(ReadSchema):
    """
    WebSockets found, hosts skipped and why, handshakes tried, assets
    created.
    """

    found:   List[WebSocketRead]
    skipped: List[PortSkip]
    tried:   int
    created: int
