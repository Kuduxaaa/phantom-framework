"""
Reflected-input engine: the scanner's own detection, needing no signature.

For each parameter the crawl found, and for request headers an application
often echoes (Referer, User-Agent, forwarding headers), a benign marker is
placed in it and the answer is read: a value that comes back unescaped where
a browser would run it, or build markup from it, is a reflected cross-site
scripting hole. The
marker carries angle brackets and quotes but nothing that executes, so the
check proves the application failed to encode output, not that code ran.
The outcome is classified by the same rules signatures use
(`docs/guides/scans.md`; `app.core.signatures.markup`).
"""

import asyncio

from typing import Any, Dict, List
from urllib.parse import urlsplit

from app.core.scanners.reflection import JSON_HEADERS, cookie_probe_points, json_probe_points, marker, path_probe_points, path_verdict, probe_points, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

GENERIC_KINDS = ('path', 'header', 'cookie', 'json')
"""
Kinds read by `path_verdict`'s plain marker-presence check rather than
`verdict`'s parameter-correlated one: none of them is a query or form
parameter `reflections()` knows how to match a value back to.
"""

REQUEST_HEADERS = ('Referer', 'User-Agent', 'X-Forwarded-For', 'X-Forwarded-Host', 'Origin')

MAX_HEADER_PAGES = 20
"""
Request headers are echoed by the page that handles them, not only by the
page the scan starts from, so a sample of the pages the crawl reached is
probed, capped so a large site does not multiply header requests without
bound.
"""


def header_pages(base_url: str, pages: Any) -> list:
    """
    A sample of distinct page addresses to probe request headers against,
    the scan's start first, each path once.
    """

    out: list = []
    seen: set = set()

    for url in [base_url, *(pages or [])]:
        path = urlsplit(url).path or '/'

        if path not in seen:
            seen.add(path)
            out.append(url)

        if len(out) >= MAX_HEADER_PAGES:
            break

    return out


def defaults_map(rows: Any) -> Dict[tuple, Dict[str, str]]:
    """
    Form control defaults keyed by `(method, path)` for `probe_points`.
    """

    return {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in rows or []}

KINDS = {
    'runs': {
        'title':       'Reflected input runs as code (XSS)',
        'severity':    'high',
        'confidence':  'firm',
    },
    'markup': {
        'title':       'Reflected input adds markup to the page (XSS)',
        'severity':    'medium',
        'confidence':  'tentative',
    },
}

REMEDIATION = 'Encode the value for the place it is written: HTML-escape it in page text, escape it for the attribute or script context it lands in, and refuse a `javascript:` address. Encoding on output, not only on input, is what stops this.'


def excerpt(body: str, needle: str, radius: int = 90) -> str:
    """
    The slice of the body around the reflected marker, trimmed.
    """

    index = body.find(needle)

    if index < 0:
        return ''

    start = max(0, index - radius)
    end = min(len(body), index + len(needle) + radius)

    return ('…' if start > 0 else '') + body[start:end] + ('…' if end < len(body) else '')


@engine_registry.register
class ReflectionEngine(Engine):
    """
    Finds reflected cross-site scripting by probing discovered parameters.
    """

    name = 'reflection'
    title = 'Reflected input'
    description = 'Places a harmless marker in each parameter the crawl found, each JSON body field and cookie the session carries, and in request headers such as Referer and User-Agent, and reports where the answer reflects it into the page unescaped.'
    consumes = ('endpoints', 'forms', 'form_defaults', 'path_points', 'pages')
    produces = ('reflection_results',)

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report reflected XSS.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by kind.
        """

        probe = marker()
        points = probe_points(context.consume('endpoints'), context.consume('forms'), context.base_url, probe, defaults_map(context.consume('form_defaults')))
        paths = path_probe_points(context.consume('path_points'), context.base_url, probe)

        for point in paths:
            point['kind'] = 'path'

        points += paths

        jsons = json_probe_points(context.inputs.get('json_points') or [], context.base_url, probe)

        for point in jsons:
            point['kind'] = 'json'

        points += jsons

        cookie_points = cookie_probe_points(context.cookies(), context.base_url, probe)

        for point in cookie_points:
            point['kind'] = 'cookie'

        points += cookie_points
        points += [{'method': 'GET', 'url': page, 'body': None, 'kind': 'header', 'header': name, 'parameter': f'header:{name}'} for page in header_pages(context.base_url, context.consume('pages')) for name in REQUEST_HEADERS]
        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'runs': 0, 'markup': 0}
        reflections: List[Dict[str, Any]] = []

        await context.log(f'Checking {len(points)} parameters for reflected input')
        await context.progress(self.name, 0, len(points))

        async def check(point: Dict[str, Any]) -> None:
            async with semaphore:
                if point.get('kind') == 'header':
                    response = await context.http.request('GET', point['url'], headers={point['header']: probe})
                elif point.get('kind') == 'cookie':
                    response = await context.http.request('GET', point['url'], headers={'Cookie': point['cookie']})
                elif point.get('kind') == 'json':
                    response = await context.http.request(point['method'], point['url'], headers=JSON_HEADERS, body=point['body'])
                else:
                    response = await context.http.request(point['method'], point['url'], headers=FORM if point['body'] is not None else None, body=point['body'])

                hit = path_verdict(response, probe) if point.get('kind') in GENERIC_KINDS else verdict(point, response, probe)

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(points))

            if hit is None:
                return

            result, meaning = hit
            state[result] += 1
            kind = KINDS[result]

            await context.report(FindingReport(
                title              = kind['title'],
                severity           = kind['severity'],
                affected_url       = point.get('place') or point['url'].split('?', 1)[0],
                affected_parameter = point['parameter'],
                cwe_id             = 'CWE-79',
                confidence         = kind['confidence'],
                description        = f'The parameter `{point["parameter"]}` is reflected into the answer and {meaning[0].lower()}{meaning[1:]} A browser would treat the reflected text as part of the page, so a crafted value could run script in a visitor\'s session. Found by placing a harmless marker in the parameter, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'reflection': {'parameter': point['parameter'], 'method': point['method'], 'url': point['url'], 'result': result, 'excerpt': excerpt(str(response.get('body') or ''), probe)}},
            ))

            reflections.append({
                'parameter': point['parameter'],
                'method':     point['method'],
                'url':        point['url'].split('?', 1)[0],
                'result':     result,
                'meaning':    meaning,
            })

        await asyncio.gather(*(check(point) for point in points), return_exceptions=False)

        # Publish a reflection map for the research engine: which parameters
        # reflected the marker and how, so the model can reason about XSS
        # leads the scanner already found without re-discovering them.
        context.publish('reflection_results', reflections)

        await context.log(f'Reflected input: {state["runs"]} that run, {state["markup"]} that add markup, in {state["checked"]} parameters')

        return state
