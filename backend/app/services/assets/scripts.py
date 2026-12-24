"""
Analyze scripts (`docs/guides/assets.md`, "Analyze scripts").

Reads the JavaScript responses already in a workspace's history (the newest
MAX_SCRIPTS, each up to MAX_SCRIPT_BYTES once decoded), finds the
endpoints they name (`app/core/assets/scripts.py`) and adds them to the
inventory as `discovered` endpoints of their origin, linked to the host
(`exposes`), with the script's flow as their source. Nothing is sent:
only stored history is read. A path named relative to the root belongs
to the script's own origin; an absolute URL to its own. Scope labels
apply as for every asset, so endpoints of other sites show as out of
scope. Running it again finds nothing new unless new scripts were
captured; a rebuild clears what it added, like other proxy evidence.
"""

from datetime import timezone
from typing import Any, Dict, List, Tuple

from sqlalchemy import or_, select

from app.core.assets.drafts import Evidence
from app.core.assets.keys import endpoint_draft, host_draft
from app.core.assets.scripts import script_endpoints
from app.core.assets.types import RelationKind, ReviewState, SourceKind
from app.models import ProxyFlow
from app.runtime.flows import body_content
from app.services.assets.access import current_actor
from app.services.assets.records import Source
from app.services.assets.writer import AssetWriter


MAX_SCRIPTS = 300

MAX_SCRIPT_BYTES = 2 * 1024 * 1024

CONFIDENCE = 0.5


def script_evidence(flow: Any, text: str) -> Tuple[Evidence, int]:
    """
    The endpoints one script names, as evidence, and how many.
    """

    evidence = Evidence()
    count = 0

    for found in script_endpoints(text):
        scheme = (found.scheme or flow.scheme or 'https').lower()
        host = host_draft(found.host or flow.host)

        if host is None:
            continue

        port = found.port or (flow.port if found.host is None else (443 if scheme == 'https' else 80))
        host = evidence.add(host)
        endpoint = endpoint_draft('GET', scheme, host.key, int(port), found.path, confidence=CONFIDENCE, templated='{' in found.path)
        endpoint.details = {'named_in_script': f'{flow.scheme}://{flow.host}{flow.path}'}
        endpoint = evidence.add(endpoint)
        evidence.link(host, RelationKind.EXPOSES, endpoint, CONFIDENCE)
        count += 1

    return evidence, count


async def analyze_scripts(session: Any, workspace: Any) -> Dict[str, int]:
    """
    Read the workspace's captured scripts and add the endpoints they name.

    Returns:
        {scripts, endpoints, created}: scripts read, endpoints named,
        assets created.
    """

    rows = await session.execute(
        select(ProxyFlow)
        .where(ProxyFlow.status_code == 200)
        .where(or_(ProxyFlow.mime_type.ilike('%javascript%'), ProxyFlow.mime_type.ilike('%ecmascript%'), ProxyFlow.path.ilike('%.js'), ProxyFlow.path.ilike('%.mjs')))
        .order_by(ProxyFlow.id.desc())
        .limit(MAX_SCRIPTS)
    )

    items: List[Tuple[Source, Evidence]] = []
    named = 0
    scripts = 0

    for flow in rows.scalars().all():
        content = body_content(flow, 'response', decoded=True)

        if content is None or not content.data:
            continue

        scripts += 1
        evidence, count = script_evidence(flow, content.data[:MAX_SCRIPT_BYTES].decode('utf-8', 'replace'))
        named += count

        if count:
            observed = flow.created_at if flow.created_at.tzinfo else flow.created_at.replace(tzinfo=timezone.utc)
            items.append((Source(SourceKind.PROXY_FLOW, f'script:{flow.id}', flow.id, observed), evidence))

    if not items:
        return {'scripts': scripts, 'endpoints': 0, 'created': 0}

    writer = AssetWriter(session, workspace.scope, actor=current_actor(), review=ReviewState.DISCOVERED)
    stats = await writer.write(items)
    await session.commit()

    return {'scripts': scripts, 'endpoints': named, 'created': len(stats.created_ids)}
