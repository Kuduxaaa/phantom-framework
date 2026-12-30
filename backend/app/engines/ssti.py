"""
Server-side template-injection engine: the scanner's own inference that a
parameter is placed into a template the server renders, needing no
signature.

For each parameter the crawl found it sends an arithmetic expression in the
syntaxes common template engines use, then reads whether the answer carries
the product the expression computes (`app.core.scanners.ssti`). A response
that shows the evaluated product, which the literal value did not, is
reported as template injection, a weakness that often leads to remote code
execution.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.reflection import defaults_map
from app.core.scanners.ssti import EXPRESSIONS, plan, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

LABELS = tuple(label for label, _ in EXPRESSIONS)

REMEDIATION = 'Never put user input into a template that is then compiled. Pass the input as data to a fixed template, or render it as plain text. If users must supply templates, render them in a sandbox that denies attribute access and builtins.'


@engine_registry.register
class SstiEngine(Engine):
    """
    Finds template injection by whether the server evaluates an expression.
    """

    name = 'ssti'
    title = 'Template injection'
    description = 'Sends each parameter the crawl found an arithmetic expression in common template syntaxes and reports where the answer shows the evaluated result, a sign the input reaches a server-rendered template.'
    consumes = ('endpoints', 'forms', 'form_defaults')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report template injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and template injections found.
        """

        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, defaults_map(context.consume('form_defaults')))

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'found': 0}

        await context.log(f'Testing {len(items)} parameters for template injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def sample(item: Dict[str, Any]) -> Any:
            requests = item['requests']
            baseline = await send(item['method'], requests['base'])
            answers = await asyncio.gather(*(send(item['method'], requests[label]) for label in LABELS))

            return next((product for product in (verdict(baseline, answer) for answer in answers) if product), None)

        async def check(item: Dict[str, Any]) -> None:
            hit = await sample(item)

            if hit is not None and await sample(item) is None:
                hit = None

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if hit is None:
                return

            state['found'] += 1

            await context.report(FindingReport(
                title              = 'Server-side template injection',
                severity           = 'critical',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-1336',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` reaches a template the server renders: an arithmetic expression came back as its computed value ({hit}), which the literal text did not. The server evaluated the input, which commonly leads to reading data or running code on the host. Found by the evaluated result, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'ssti': {'parameter': item['parameter'], 'method': item['method'], 'evaluated': hit}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'Template injection: {state["found"]} found in {state["checked"]} parameters')

        return state
