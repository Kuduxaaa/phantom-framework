"""
XPath-injection engine: the scanner's own detection, needing no signature.

For each parameter the crawl found it sends a value that closes a quote and
values that pit an always-true XPath condition against an always-false one,
and reads how the answers differ (`app.core.scanners.xpathi`). An XPath error
the balanced value did not draw, or a page that follows the true and false
conditions, is reported as XPath injection. Nothing is read from the XML
document; the payloads only ask the query to agree or disagree with itself.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.xpathi import SUFFIXES, plan, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

LABELS = tuple(label for label, _ in SUFFIXES)

REMEDIATION = 'Build the XPath query with variables, not by joining strings: bind the input through `setXPathVariable`/a variable resolver, or escape it for the quote context it lands in. Validating the input against an allow-list helps, but is not enough on its own.'


@engine_registry.register
class XPathInjectionEngine(Engine):
    """
    Finds XPath injection by how the application answers crafted values.
    """

    name = 'xpathi'
    title = 'XPath injection'
    description = 'Sends each parameter the crawl found a quote-closing value and always-true against always-false XPath conditions, and reports where the answers show the value reaching an XPath query.'
    consumes = ('endpoints', 'forms', 'form_defaults', 'parameter_values')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report XPath injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by kind.
        """

        values = {(row['method'], row['path'], row['parameter']): row['value'] for row in context.consume('parameter_values')}
        form_defaults = {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in context.consume('form_defaults')}
        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, values, MAX_PARAMETERS, form_defaults)

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'error': 0, 'boolean': 0}

        await context.log(f'Testing {len(items)} parameters for XPath injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def sample(item: Dict[str, Any]) -> Any:
            requests = item['requests']
            baseline = await send(item['method'], requests['base'])
            answers = dict(zip(LABELS, await asyncio.gather(*(send(item['method'], requests[label]) for label in LABELS))))

            return verdict(baseline, answers, item['value'])

        async def check(item: Dict[str, Any]) -> None:
            hit = await sample(item)

            if hit is not None and hit[0] == 'boolean':
                again = await sample(item)

                if again is None or again[0] != 'boolean':
                    hit = None

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if hit is None:
                return

            result, meaning = hit
            state[result] += 1
            detail = f'the application reported an {meaning} XPath error that its balanced value did not' if result == 'error' else meaning

            await context.report(FindingReport(
                title              = 'XPath injection',
                severity           = 'high',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-643',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` reaches an XPath query: {detail}. A crafted value could read parts of the XML document the query runs over, such as another account\'s record. Found by how the application answered, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'xpath_injection': {'parameter': item['parameter'], 'method': item['method'], 'reading': result}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'XPath injection: {state["error"]} by error, {state["boolean"]} by true/false, in {state["checked"]} parameters')

        return state
