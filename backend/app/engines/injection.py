"""
Database-injection engine: the scanner's own inference that a parameter
reaches a SQL query, needing no signature.

For each parameter the crawl found it sends the parameter's normal value,
then values that close a quote or add an always-true against an always-false
condition, and reads how the answers differ (`app.core.scanners.sqli`). A
database error the normal value did not draw, or a page that follows the
true and false conditions, is reported as SQL injection. Nothing is read or
written from the database.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.reflection import probe_points
from app.core.scanners.sqli import probes, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

BASE_VALUE = '1'

MAX_PARAMETERS = 60

KINDS = {
    'error': {
        'title':      'SQL injection (database error)',
        'confidence': 'firm',
    },
    'boolean': {
        'title':      'SQL injection (true/false inference)',
        'confidence': 'firm',
    },
}

REMEDIATION = 'Build every query with parameters (prepared statements or bound parameters), never by joining strings. An ORM or query builder does this. Validating the input is not enough on its own.'


@engine_registry.register
class InjectionEngine(Engine):
    """
    Finds SQL injection by how the application answers crafted values.
    """

    name = 'injection'
    title = 'Database injection'
    description = 'Sends each parameter the crawl found a quote-closing value and always-true against always-false conditions, and reports where the answers show the value reaching a SQL query.'
    consumes = ('endpoints', 'forms')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report SQL injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by kind.
        """

        endpoints = context.consume('endpoints')
        forms = context.consume('forms')
        plan = probes(BASE_VALUE)
        base_points = probe_points(endpoints, forms, context.base_url, BASE_VALUE)[:MAX_PARAMETERS]
        variants = {step['label']: probe_points(endpoints, forms, context.base_url, step['value']) for step in plan}

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'error': 0, 'boolean': 0}

        await context.log(f'Testing {len(base_points)} parameters for database injection')
        await context.progress(self.name, 0, len(base_points))

        async def send(point: Dict[str, Any]) -> Dict[str, Any]:
            return await context.http.request(point['method'], point['url'], headers=FORM if point.get('body') is not None else None, body=point.get('body'))

        async def sample(index: int, point: Dict[str, Any]) -> Any:
            baseline = await send(point)
            answers = dict(zip(variants, await asyncio.gather(*(send(variants[label][index]) for label in variants))))

            return verdict(baseline, answers, BASE_VALUE)

        async def check(index: int, point: Dict[str, Any]) -> None:
            async with semaphore:
                hit = await sample(index, point)

                if hit is not None and hit[0] == 'boolean':
                    again = await sample(index, point)

                    if again is None or again[0] != 'boolean':
                        hit = None

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(base_points))

            if hit is None:
                return

            result, meaning = hit
            state[result] += 1
            kind = KINDS[result]
            detail = f'the database reported a {meaning} syntax error that its normal value did not' if result == 'error' else meaning

            await context.report(FindingReport(
                title              = kind['title'],
                severity           = 'high',
                affected_url       = point['url'].split('?', 1)[0],
                affected_parameter = point['parameter'],
                cwe_id             = 'CWE-89',
                confidence         = kind['confidence'],
                description        = f'The parameter `{point["parameter"]}` reaches a SQL query: {detail}. A crafted value could read or change data the query touches. Found by how the application answered, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'injection': {'parameter': point['parameter'], 'method': point['method'], 'reading': result}},
            ))

        await asyncio.gather(*(check(index, point) for index, point in enumerate(base_points)))
        await context.log(f'Database injection: {state["error"]} by error, {state["boolean"]} by true/false, in {state["checked"]} parameters')

        return state
