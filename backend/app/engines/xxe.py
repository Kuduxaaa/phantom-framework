"""
XXE engine: the scanner's own detection, needing no signature.

For each XML request the crawl found in a page's scripts or saw in traffic
(`xml_points`) it checks the parser two ways (`app.core.scanners.xxe`):

- In-band. It resends the body with a document type that declares an internal
  entity carrying a marker; the marker comes back expanded only when the
  parser resolves the entity. Benign — the entity holds only a marker.
- Out-of-band. It declares an external entity pointing at a one-time callback
  URL; a request reaching the callback proves the parser fetched it, which is
  blind XXE even when nothing is reflected.
"""

import asyncio

from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.scanners.xxe import craft, oob_bodies, token, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


XML = {'Content-Type': 'application/xml'}

MAX_POINTS = 25

OOB_WAIT = 6.0

REMEDIATION = 'Turn off document type declarations and external entities in the XML parser: for libxml set `LIBXML_NONET` and do not pass `LIBXML_NOENT`; for Java set `disallow-doctype-decl` to true on the factory; for .NET set `XmlResolver` to null. Do not accept a document type from the client.'


def _url(base_url: str, path: str) -> str:
    root = urlsplit(base_url)
    split = urlsplit(path)

    return urlunsplit((root.scheme or 'http', root.netloc, split.path or path, split.query, ''))


@engine_registry.register
class XxeEngine(Engine):
    """
    Finds XML external-entity processing by an expanded entity or a callback.
    """

    name = 'xxe'
    title = 'XXE'
    description = 'Resends an XML request with a declared entity, in-band (a marker that comes back expanded) and out-of-band (an external entity pointing at a one-time callback), and reports where the parser resolves it.'
    consumes = ('xml_points',)

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every XML request and report external-entity processing.

        Args:
            context: Shared scan context.

        Returns:
            Requests checked and findings by reading.
        """

        seen: set = set()
        points: List[Dict[str, Any]] = []

        for point in [*context.consume('xml_points'), *(context.inputs.get('xml_points') or [])]:
            key = (str(point.get('method') or 'POST').upper(), str(point.get('path') or ''))

            if key not in seen and len(points) < MAX_POINTS:
                seen.add(key)
                points.append(point)

        oob = context.inputs.get('oob')
        oob_ready = oob is not None and oob.available()

        state = {'checked': 0, 'inband': 0, 'oob': 0}
        reported: set = set()

        await context.log(f'Testing {len(points)} XML request(s) for external-entity processing')
        await context.progress(self.name, 0, max(1, len(points)))

        def located(point: Dict[str, Any]) -> Tuple[Optional[str], str, str, Tuple[str, str]]:
            body = point.get('body')
            method = str(point.get('method') or 'POST').upper()
            url = _url(context.base_url, str(point.get('path') or '/'))

            return (body if isinstance(body, str) and body.strip() else None), method, url, (method, urlsplit(url).path)

        async def report(url: str, method: str, reading: str) -> None:
            detail = ('a document type that declared an internal entity came back with the entity expanded, which a reflection of the body could not show'
                      if reading == 'inband' else
                      'an external entity pointing at a one-time callback was fetched by the parser, so a request reached the callback')

            await context.report(FindingReport(
                title              = 'XML external-entity (XXE) processing' if reading == 'inband' else 'XXE (blind, out-of-band)',
                severity           = 'high',
                affected_url       = url.split('?', 1)[0],
                cwe_id             = 'CWE-611',
                confidence         = 'firm',
                description        = f'The XML request to `{urlsplit(url).path}` is parsed with entity processing left on: {detail}. An external entity could read a file on the host or reach another service. Found by the parser\'s own behaviour, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'xxe': {'method': method, 'url': url, 'reading': reading}},
            ))

        async def inband(point: Dict[str, Any]) -> None:
            body, method, url, key = located(point)
            state['checked'] += 1
            await context.progress(self.name, state['checked'], max(1, len(points)))

            if body is None:
                return

            marker, entity = token()
            probe = craft(body, marker, entity)

            if probe is None:
                return

            baseline = await context.http.request(method, url, headers=XML, body=body)
            response = await context.http.request(method, url, headers=XML, body=probe)

            if verdict(baseline, response, marker) is not None:
                reported.add(key)
                state['inband'] += 1
                await report(url, method, 'inband')

        async def oob_fire(point: Dict[str, Any]) -> Any:
            body, method, url, key = located(point)

            if body is None or key in reported:
                return None

            mark = oob.mint(f'xxe {method} {urlsplit(url).path}')
            bodies = oob_bodies(body, oob.url(mark))

            if not bodies:
                return None

            await asyncio.gather(*(context.http.request(method, url, headers=XML, body=probe) for probe in bodies))

            return key, url, method, mark

        await asyncio.gather(*(inband(point) for point in points))

        if oob_ready:
            fired = [result for result in await asyncio.gather(*(oob_fire(point) for point in points)) if result]
            waited = await asyncio.gather(*(oob.wait(mark, OOB_WAIT) for *_, mark in fired))

            for (key, url, method, _mark), interactions in zip(fired, waited):
                if interactions and key not in reported:
                    reported.add(key)
                    state['oob'] += 1
                    await report(url, method, 'oob')

        await context.log(f'XXE: {state["inband"]} in-band, {state["oob"]} by callback, in {state["checked"]} XML request(s)')

        return state
