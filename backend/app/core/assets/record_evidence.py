"""
What targets, scans and findings say about the attack surface.

- A target names a host (a wildcard target `*.example.com` names its
  domain), which `belongs_to` the target; its recorded IP address is an
  `ip` the host `resolves_to`; its technology stack becomes `uses`
  edges.
- A scan names the URL it ran against (the host and service) and the
  pages it found with parameters: the endpoints that take them
  (`docs/guides/assets.md`).
- A finding names its affected URL (or, without one, its target's
  host): the host, the service and the endpoint, each `affected_by` the
  finding.
"""

from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from app.core.assets.drafts import AssetDraft, Evidence, RelationDraft
from app.core.assets.keys import domain_draft, endpoint_draft, host_draft, service_draft, technology_draft
from app.core.assets.limits import MAX_PARAMETERS_PER_ENDPOINT
from app.core.assets.types import PeerKind, RelationKind
from app.core.assets.values import parse_host, split_url


def host_and_domain(evidence: Evidence, host: str, confidence: float) -> Optional[AssetDraft]:
    """
    Add a host (a name, address, `host:port` or URL) and, for a
    subdomain, its domain with the `contains` edge; None when no valid
    host can be read.
    """

    try:
        draft = parse_host(host.strip().removeprefix('*.'))

    except ValueError:
        return None

    draft.confidence = confidence

    draft = evidence.add(draft)
    domain = domain_draft(draft.key, confidence)

    if domain is not None:
        evidence.link(evidence.add(domain), RelationKind.CONTAINS, draft, confidence)

    return draft


def url_assets(evidence: Evidence, url: str, confidence: float, method: str = 'GET', endpoint: bool = True) -> list:
    """
    Host, service and (optionally) endpoint of a URL, linked; an empty
    list when the URL cannot be read.
    """

    try:
        scheme, host, port, path, _query = split_url(url if '://' in url else f'https://{url}')

    except ValueError:
        return []

    draft = host_and_domain(evidence, host, confidence)

    if draft is None:
        return []

    service = evidence.add(service_draft(draft.key, port, scheme, confidence))
    evidence.link(draft, RelationKind.SERVES, service, confidence)
    found = [draft, service]

    if endpoint:
        point = evidence.add(endpoint_draft(method, scheme, draft.key, port, path, confidence))
        evidence.link(draft, RelationKind.EXPOSES, point, confidence)
        found.append(point)

    return found


def peer(evidence: Evidence, drafts: Iterable[AssetDraft], relation: RelationKind, kind: PeerKind, object_id: int, confidence: float) -> None:
    """
    Edges from assets to a finding or target.
    """

    for draft in drafts:
        evidence.relations.append(RelationDraft(
            source     = draft.identity,
            relation   = relation,
            peer_kind  = kind,
            peer_id    = object_id,
            confidence = confidence,
        ))


def target_evidence(target_id: int, identifier: str, ip_address: Optional[str], tech_stack: Any) -> Evidence:
    """
    The assets a target names.
    """

    evidence = Evidence()
    draft = host_and_domain(evidence, identifier or '', 1.0)

    if draft is None:
        return evidence

    peer(evidence, [draft], RelationKind.BELONGS_TO, PeerKind.TARGET, target_id, 1.0)
    address = host_draft(ip_address or '', 0.9)

    if address is not None and address.key != draft.key:
        evidence.link(draft, RelationKind.RESOLVES_TO, evidence.add(address), 0.9)

    for entry in tech_stack if isinstance(tech_stack, list) else []:
        name = entry.get('name') if isinstance(entry, dict) else entry
        version = entry.get('version') if isinstance(entry, dict) else None
        technology = technology_draft(str(name), 0.8) if name else None

        if technology is not None:
            evidence.link(draft, RelationKind.USES, evidence.add(technology), 0.8, version=version, evidence='target')

    return evidence


def scan_evidence(url: Optional[str], target_id: int, pages: Any = None, forms: Any = None) -> Evidence:
    """
    The host and service a scan ran against, and the endpoints whose
    parameters it found. Names it only guessed are not among them.

    Args:
        url: Where the scan started.
        target_id: Its target.
        pages: The site as the scan recorded it (`scan_traffic.py`).
        forms: Observed form actions and names, even when never requested.
    """

    evidence = Evidence()
    drafts = url_assets(evidence, url or '', 0.9, endpoint=False)
    peer(evidence, drafts[:1], RelationKind.BELONGS_TO, PeerKind.TARGET, target_id, 0.9)

    for page in pages if isinstance(pages, list) else []:
        if not page.get('params'):
            continue

        found = url_assets(evidence, str(page.get('url') or ''), 0.9)

        if found:
            found[-1].attributes['parameters'] = list(page['params'])

    if not drafts or not isinstance(forms, list):
        return evidence

    # Keep the scan origin fixed. An action is a path, never a new authority.
    origin = urlsplit(url)
    for form in forms:
        if not isinstance(form, dict) or form.get('method') != 'POST':
            continue
        path = form.get('path')
        names = form.get('inputs')
        if not isinstance(path, str) or not path.startswith('/') or not isinstance(names, list):
            continue
        action = origin._replace(path=path, query='', fragment='').geturl()
        found = url_assets(evidence, action, 0.9, method='POST')
        if found:
            attributes = found[-1].attributes
            previous = attributes.get('parameters', [])
            fields = [name[:128] for name in names if isinstance(name, str) and name]
            attributes['parameters'] = sorted(set(previous + fields))[:MAX_PARAMETERS_PER_ENDPOINT]

    return evidence


def finding_evidence(finding_id: int, affected_url: Optional[str], target_identifier: str) -> Evidence:
    """
    The assets a finding affects, each `affected_by` it.
    """

    evidence = Evidence()
    drafts = url_assets(evidence, affected_url, 0.8) if affected_url else []

    if not drafts:
        draft = host_and_domain(evidence, target_identifier or '', 0.8)
        drafts = [draft] if draft is not None else []

    peer(evidence, drafts, RelationKind.AFFECTED_BY, PeerKind.FINDING, finding_id, 0.9)

    return evidence
