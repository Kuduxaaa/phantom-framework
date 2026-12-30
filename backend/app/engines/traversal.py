"""
Path-traversal engine: the scanner's own inference that a parameter reaches
the file system, needing no signature.

For each parameter the crawl found it sends a value that climbs out of the
served directory and names a file every host has, then reads whether the
answer carries that file's unmistakable content
(`app.core.scanners.traversal`). A response that discloses the file, which
the parameter's normal value did not, is reported as path traversal. The
files are only read, never written.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.reflection import defaults_map
from app.core.scanners.traversal import PAYLOADS, plan, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

LABELS = tuple(label for label, _ in PAYLOADS)

REMEDIATION = 'Do not build a file path from user input. Map the value to an allow-list of known files, or take an identifier and resolve it server-side. If a path is unavoidable, resolve it and confirm the result stays inside the intended directory before opening it.'


@engine_registry.register
class TraversalEngine(Engine):
    """
    Finds path traversal by whether a parameter discloses a system file.
    """

    name = 'traversal'
    title = 'Path traversal'
    description = 'Sends each parameter the crawl found a value that climbs out of the served directory to a known system file and reports where the answer discloses it.'
    consumes = ('endpoints', 'forms', 'form_defaults')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report path traversal.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and files disclosed.
        """

        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, defaults_map(context.consume('form_defaults')))

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'found': 0}

        await context.log(f'Testing {len(items)} parameters for path traversal')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def check(item: Dict[str, Any]) -> None:
            requests = item['requests']
            baseline = await send(item['method'], requests['base'])
            answers = await asyncio.gather(*(send(item['method'], requests[label]) for label in LABELS))
            hit = next((family for family in (verdict(baseline, answer) for answer in answers) if family), None)

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if hit is None:
                return

            state['found'] += 1
            system = 'a Unix password file (/etc/passwd)' if hit == 'unix' else 'a Windows configuration file (win.ini)'

            await context.report(FindingReport(
                title              = 'Path traversal (local file disclosure)',
                severity           = 'high',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-22',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` reads a file path the request chooses: a value that climbs out of the served directory returned {system}, which the normal value did not. An attacker can read source, configuration and secrets outside the web root. Found by the file the application disclosed, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'traversal': {'parameter': item['parameter'], 'method': item['method'], 'file': hit}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'Path traversal: {state["found"]} found in {state["checked"]} parameters')

        return state
