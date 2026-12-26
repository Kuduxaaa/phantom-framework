"""
XXE engine: the scanner's own detection, needing no signature.

For each XML request seen in the site's traffic (`inputs['xml_points']`,
read from captured or imported POST/PUT bodies) it sends the body again with
a document type that declares an internal entity holding a unique marker,
and reports where the answer carries the expanded marker
(`app.core.scanners.xxe`). The marker shows only when the parser resolves the
declared entity, which is the door to external-entity attacks; the entity is
internal, so the proof reads nothing from the host.
"""

import asyncio

from typing import Any, Dict, List
from urllib.parse import urlsplit, urlunsplit

from app.core.scanners.xxe import craft, token, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


XML = {'Content-Type': 'application/xml'}

MAX_POINTS = 25

REMEDIATION = 'Turn off document type declarations and external entities in the XML parser: for libxml set `LIBXML_NONET` and do not pass `LIBXML_NOENT`; for Java set `disallow-doctype-decl` to true on the factory; for .NET set `XmlResolver` to null. Do not accept a document type from the client.'


def _url(base_url: str, path: str) -> str:
    root = urlsplit(base_url)
    split = urlsplit(path)

    return urlunsplit((root.scheme or 'http', root.netloc, split.path or path, split.query, ''))


@engine_registry.register
class XxeEngine(Engine):
    """
    Finds XML external-entity processing by whether a declared entity expands.
    """

    name = 'xxe'
    title = 'XXE'
    description = 'Resends an XML request seen in traffic with an internal entity carrying a marker, and reports where the answer shows the expanded marker, a sign the parser resolves declared entities.'
    consumes = ('xml_points',)

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every captured XML request and report entity processing.

        Args:
            context: Shared scan context.

        Returns:
            Requests checked and findings.
        """

        # XML requests the crawl found in a page's own scripts, and any seen
        # in captured or imported traffic; one per method and path.
        seen: set = set()
        points: List[Dict[str, Any]] = []

        for point in [*context.consume('xml_points'), *(context.inputs.get('xml_points') or [])]:
            key = (str(point.get('method') or 'POST').upper(), str(point.get('path') or ''))

            if key not in seen and len(points) < MAX_POINTS:
                seen.add(key)
                points.append(point)

        state = {'checked': 0, 'found': 0}

        await context.log(f'Testing {len(points)} XML request(s) for external-entity processing')
        await context.progress(self.name, 0, len(points))

        async def check(point: Dict[str, Any]) -> None:
            body = point.get('body')
            method = str(point.get('method') or 'POST').upper()
            url = _url(context.base_url, str(point.get('path') or '/'))

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(points))

            if not isinstance(body, str) or not body.strip():
                return

            marker, entity = token()
            probe = craft(body, marker, entity)

            if probe is None:
                return

            baseline = await context.http.request(method, url, headers=XML, body=body)
            response = await context.http.request(method, url, headers=XML, body=probe)

            if verdict(baseline, response, marker) is None:
                return

            state['found'] += 1

            await context.report(FindingReport(
                title              = 'XML external-entity (XXE) processing',
                severity           = 'high',
                affected_url       = url.split('?', 1)[0],
                cwe_id             = 'CWE-611',
                confidence         = 'firm',
                description        = f'The XML request to `{urlsplit(url).path}` is parsed with entity processing left on: a document type that declared an internal entity came back with the entity expanded, which a reflection of the body could not show. An external entity could read a file on the host or reach another service. Found by the expanded marker, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'xxe': {'method': method, 'url': url, 'expanded': True}},
            ))

        await asyncio.gather(*(check(point) for point in points))
        await context.log(f'XXE: {state["found"]} found in {state["checked"]} captured XML request(s)')

        return state
