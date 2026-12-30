"""
PHP code-injection engine: the scanner's own detection, needing no
signature.

For each parameter the crawl found it sends an arithmetic expression written
as PHP, in the shapes input lands in, and reads whether the answer shows the
computed product the literal text did not (`app.core.scanners.phpi`). A
product that shows only when the input is written as code means the server
evaluates it as PHP. Only arithmetic is sent, so a hit proves evaluation,
not that anything was run against the host.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.phpi import EXPRESSIONS, plan, verdict
from app.core.scanners.reflection import defaults_map
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

LABELS = tuple(label for label, _ in EXPRESSIONS)

REMEDIATION = 'Never pass user input to `eval`, `assert`, `preg_replace` with the `/e` modifier, `create_function`, or a callback built from input. Keep code and data apart: look up an allowed action from a fixed table instead of evaluating the input.'


@engine_registry.register
class PhpInjectionEngine(Engine):
    """
    Finds PHP code injection by whether the server evaluates an expression.
    """

    name = 'phpi'
    title = 'PHP code injection'
    description = 'Sends each parameter the crawl found an arithmetic expression written as PHP and reports where the answer shows the computed result, a sign the input is evaluated as code.'
    consumes = ('endpoints', 'forms', 'form_defaults')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report PHP code injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and PHP code injections found.
        """

        form_defaults = defaults_map(context.consume('form_defaults'))
        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, form_defaults)

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'found': 0}

        await context.log(f'Testing {len(items)} parameters for PHP code injection')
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
                title              = 'PHP code injection',
                severity           = 'critical',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-94',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` is evaluated as PHP: an arithmetic expression written as code came back as its computed value ({hit}), which the literal text did not. The server ran the input, which leads to running code on the host. Found by the evaluated result, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'php_injection': {'parameter': item['parameter'], 'method': item['method'], 'evaluated': hit}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'PHP code injection: {state["found"]} found in {state["checked"]} parameters')

        return state
