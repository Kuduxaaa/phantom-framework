"""
What one captured flow says about the attack surface.

Read from the flow's summary columns and headers only, never its
bodies:

- the host (domain, subdomain or ip) and, for a subdomain, its domain
  (`contains`);
- the service (`host:port/scheme`, `serves`);
- the endpoint (method and path template, `exposes`), unless the request
  is static media or a stylesheet (`app.core.capture.preset`; scripts
  are kept), with the query's parameter names. The requests of a scan
  and of Intruder also carry guessed names and payloads, so theirs are
  not read; a scan's come from its own record of the site instead
  (`record_evidence.scan_evidence`);
- a WebSocket endpoint for upgrade handshakes;
- GraphQL and OpenAPI entry points recognised by their path;
- technologies from the response headers (`uses`, the version on the
  edge).
"""

from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

from app.core.assets.drafts import Evidence
from app.core.assets.fingerprints import detect
from app.core.assets.keys import api_draft, domain_draft, endpoint_draft, host_draft, service_draft, technology_draft, websocket_draft
from app.core.assets.limits import MAX_PARAMETERS_PER_ENDPOINT
from app.core.assets.paths import normalize_path, parameter_names
from app.core.assets.types import RelationKind
from app.core.capture.preset import is_static


GRAPHQL_PATHS = ('/graphql', '/graphiql', '/api/graphql', '/v1/graphql', '/query')

OPENAPI_NAMES = ('openapi.json', 'openapi.yaml', 'swagger.json', 'swagger.yaml', 'api-docs', 'v2/api-docs', 'v3/api-docs')


GUESSING_SOURCES = ('scan', 'intruder')
"""
Flow sources that try paths nobody has seen.
"""


@dataclass
class FlowFacts:
    """
    The columns of a flow the inventory reads.

    Attributes:
        id: Flow id.
        method: Request method.
        scheme: `http` or `https`.
        host: Host as captured.
        port: Port.
        path: Path as captured.
        query: Query string, if any (only its names are read).
        status_code: Response status, if any.
        mime_type: Response media type, if any.
        kind: `http` or `websocket`.
        source: How the flow entered the history (`proxy`, `scan`...).
        response_headers: (name, value) pairs.
    """

    id:               int
    method:           str
    scheme:           str
    host:             str
    port:             int
    path:             str
    query:            Optional[str] = None
    status_code:      Optional[int] = None
    mime_type:        Optional[str] = None
    kind:             str = 'http'
    source:           str = 'proxy'
    response_headers: Sequence[Sequence[Any]] = field(default_factory=list)


def api_kind(path: str) -> Optional[str]:
    """
    `graphql` or `openapi` when a path is a well-known entry point of
    one, else None.
    """

    lowered = path.lower().rstrip('/')

    if lowered in GRAPHQL_PATHS or lowered.endswith('/graphql'):
        return 'graphql'

    if any(lowered.endswith('/' + name) for name in OPENAPI_NAMES):
        return 'openapi'

    return None


def guessed_wrong(flow: FlowFacts) -> bool:
    """
    Whether a scan or an attack tried a path that is not there: a guess
    that got no answer, or 404 or 410, shows no endpoint.
    """

    return flow.source in GUESSING_SOURCES and flow.status_code in (None, 0, 404, 410)


def flow_evidence(flow: FlowFacts) -> Evidence:
    """
    The assets and relations one flow shows.

    Args:
        flow: Flow columns.

    Returns:
        Evidence; empty when the host is not valid.
    """

    evidence = Evidence()
    host = host_draft(flow.host)

    if host is None:
        return evidence

    host = evidence.add(host)
    domain = domain_draft(host.key)

    if domain is not None:
        evidence.link(evidence.add(domain), RelationKind.CONTAINS, host)

    scheme = (flow.scheme or 'http').lower()
    service = evidence.add(service_draft(host.key, flow.port, scheme))
    evidence.link(host, RelationKind.SERVES, service)
    path = normalize_path(flow.path or '/')

    if flow.kind == 'websocket':
        socket = evidence.add(websocket_draft(scheme, host.key, flow.port, path, confidence=0.95))
        evidence.link(host, RelationKind.EXPOSES, socket, 0.95)

    elif not is_static(path, flow.mime_type) and not guessed_wrong(flow):
        endpoint = endpoint_draft(flow.method or 'GET', scheme, host.key, flow.port, path, confidence=0.9)
        endpoint.attributes['parameters'] = [] if flow.source in GUESSING_SOURCES else parameter_names(flow.query or '', MAX_PARAMETERS_PER_ENDPOINT)
        endpoint.details = {'status': flow.status_code}
        endpoint = evidence.add(endpoint)
        evidence.link(host, RelationKind.EXPOSES, endpoint, 0.9)
        kind = api_kind(path)

        if kind is not None and (flow.status_code or 0) < 400:
            api = evidence.add(api_draft(kind, scheme, host.key, flow.port, path, confidence=0.7))
            evidence.link(api, RelationKind.DESCRIBES, endpoint, 0.7)
            evidence.link(host, RelationKind.EXPOSES, api, 0.7)

    for technology in detect(flow.response_headers or []):
        draft = technology_draft(technology.name, technology.confidence)

        if draft is None:
            continue

        draft.details = {'evidence': technology.evidence, 'version': technology.version}
        draft = evidence.add(draft)
        evidence.link(host, RelationKind.USES, draft, technology.confidence, version=technology.version, evidence=technology.evidence)

    return evidence


def facts_of(row: Any) -> FlowFacts:
    """
    Flow facts from a row with the flow's column names.
    """

    return FlowFacts(
        id               = int(row.id),
        method           = row.method,
        scheme           = row.scheme,
        host             = row.host,
        port             = int(row.port),
        path             = row.path,
        query            = row.query,
        status_code      = row.status_code,
        mime_type        = row.mime_type,
        kind             = row.kind or 'http',
        source           = str(getattr(row.source, 'value', row.source) or 'proxy').lower(),
        response_headers = row.response_headers or [],
    )

