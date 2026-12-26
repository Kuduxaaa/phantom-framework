"""
SSRF engine: the scanner's own detection, needing no signature.

For each parameter that looks like it carries an address it does two benign
checks (`app.core.scanners.ssrf`): it points the parameter at a unique
callback URL on the scan's out-of-band server and reports an SSRF if that
server is called, and it points the parameter at the cloud-metadata address
and reports an SSRF if a metadata listing comes back. Only addresses are
sent; nothing acts on the host.
"""

import asyncio

from typing import Any, Dict, Tuple

from app.core.scanners.ssrf import METADATA, candidates, fill, metadata_verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 40

OOB_WAIT = 6.0

BASELINE = 'phantom-ssrf-base'

REMEDIATION = 'Do not fetch a URL built from user input. Accept a choice from a fixed list and map it to the address on the server; if a URL must be taken, allow only an explicit set of hosts and schemes, resolve the host and reject private, loopback and link-local addresses (including the cloud metadata address), and do not follow redirects into them.'


@engine_registry.register
class SsrfEngine(Engine):
    """
    Finds SSRF by a callback the target makes or a metadata listing it returns.
    """

    name = 'ssrf'
    title = 'SSRF'
    description = 'Points each address-like parameter at a one-time callback URL and at the cloud-metadata address, and reports where the server calls back or returns metadata, a sign it fetches an address the parameter names.'
    consumes = ('endpoints', 'forms', 'form_defaults', 'parameter_values')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe address-like parameters and report server-side request forgery.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by kind.
        """

        values = {(row['method'], row['path'], row['parameter']): row['value'] for row in context.consume('parameter_values')}
        form_defaults = {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in context.consume('form_defaults')}
        items = candidates(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, values, form_defaults)

        oob = context.inputs.get('oob')
        oob_ready = oob is not None and oob.available()

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': len(items), 'oob': 0, 'metadata': 0}
        reported: set = set()

        await context.log(f'Testing {len(items)} address-like parameter(s) for SSRF' + ('' if oob_ready else ' (no callback address set; metadata check only)'))
        await context.progress(self.name, 0, max(1, len(items)))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def report(item: Dict[str, Any], kind: str, evidence: str) -> None:
            key = (item['method'], item['affected_url'], item['parameter'])

            if key in reported:
                return

            reported.add(key)
            state[kind] += 1

            detail = ('the scan\'s out-of-band server was called when the parameter was given a one-time URL, so the server fetched an address the parameter named'
                      if kind == 'oob' else
                      f'the cloud metadata service answered through the parameter ({evidence}), so the server fetched an internal address it should not reach')

            await context.report(FindingReport(
                title              = 'Server-side request forgery (SSRF)',
                severity           = 'critical' if kind == 'metadata' else 'high',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-918',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` makes the server fetch an address: {detail}. A crafted value could reach internal services or cloud metadata. Found by the server\'s own request, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'ssrf': {'parameter': item['parameter'], 'method': item['method'], 'reading': kind}},
            ))

        async def metadata_check(item: Dict[str, Any]) -> None:
            point = item['point']
            baseline = await send(item['method'], fill(point, BASELINE))

            for address in METADATA:
                answer = await send(item['method'], fill(point, address))
                hit = metadata_verdict(baseline, answer)

                if hit:
                    await report(item, 'metadata', hit)
                    return

        async def oob_send(item: Dict[str, Any]) -> Tuple[Dict[str, Any], str]:
            token = oob.mint(f'ssrf {item["method"]} {item["affected_url"]} {item["parameter"]}')
            await send(item['method'], fill(item['point'], oob.url(token)))

            return item, token

        await asyncio.gather(*(metadata_check(item) for item in items))

        if oob_ready and items:
            fired = await asyncio.gather(*(oob_send(item) for item in items))
            waited = await asyncio.gather(*(oob.wait(token, OOB_WAIT) for _, token in fired))

            for (item, _token), interactions in zip(fired, waited):
                if interactions:
                    await report(item, 'oob', 'callback')

        await context.progress(self.name, max(1, len(items)), max(1, len(items)))
        await context.log(f'SSRF: {state["oob"]} by callback, {state["metadata"]} by metadata, in {state["checked"]} parameters')

        return state
