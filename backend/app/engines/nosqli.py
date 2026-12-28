"""
NoSQL-injection engine: the scanner's own detection, needing no
signature.

For each top-level field of a JSON request body seen in traffic, it
sends the field's own value, then a query operator built to match
almost any value against one built to match a value nothing has, and
an invalid `$regex` on its own, and reads how the answers differ
(`app.core.scanners.nosqli`). A database error the field's own value
did not draw, or a page that follows the two operators, is reported as
NoSQL injection.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.nosqli import plan, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


MAX_FIELDS = 60

LABELS = ('true', 'false', 'error')

REMEDIATION = 'Reject a value whose JSON type is not the scalar the field expects (a string, number or boolean, never an object carrying a `$` operator) before it reaches the driver. A query built from parameters your own code chooses, never from a client-supplied object, does this; some drivers can also disable `$where` and other operators outright.'


@engine_registry.register
class NoSqlInjectionEngine(Engine):
    """
    Finds NoSQL injection by how the application answers a JSON field
    replaced with a query operator.
    """

    name = 'nosqli'
    title = 'NoSQL injection'
    description = "Replaces each JSON body field's value with a MongoDB-style query operator and reports where the answers show the field reaching a query rather than being compared as plain data."
    consumes = ()

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every JSON field seen in traffic and report NoSQL injection.

        Args:
            context: Shared scan context.

        Returns:
            Fields checked and findings by kind.
        """

        items = plan(context.inputs.get('json_points') or [], context.base_url, MAX_FIELDS)

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'error': 0, 'boolean': 0}

        await context.log(f'Testing {len(items)} JSON fields for NoSQL injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                return await context.http.request(method, request['url'], headers=request.get('headers'), body=request.get('body'))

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
            detail = f'the database reported a {meaning} error that its own value did not' if result == 'error' else meaning

            await context.report(FindingReport(
                title              = 'NoSQL injection',
                severity           = 'high',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-943',
                confidence         = 'firm',
                description        = f'The JSON field `{item["parameter"]}` reaches a MongoDB-style query: {detail}. A crafted value could read or change data the query touches, such as signing in with no password. Found by how the application answered, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'nosqli': {'parameter': item['parameter'], 'method': item['method'], 'reading': result}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'NoSQL injection: {state["error"]} by error, {state["boolean"]} by true/false, in {state["checked"]} fields')

        return state
