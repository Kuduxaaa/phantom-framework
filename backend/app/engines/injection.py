"""
Database-injection engine: the scanner's own inference that a parameter
reaches a SQL query, needing no signature.

For each parameter the crawl found, and each field of a JSON request body
seen in traffic, it sends the normal value, then values that close a quote
or add an always-true against an always-false condition, and reads how the
answers differ (`app.core.scanners.sqli`). A database error the normal value
did not draw, or a page that follows the true and false conditions, is
reported as SQL injection. Nothing is read or written from the database.
"""

import asyncio
import time

from typing import Any, Dict, Optional

from app.core.scanners import timing
from app.core.scanners.sqli import SUFFIXES, plan, time_plan, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.http import ScanStopped
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

LABELS = tuple(label for label, _ in SUFFIXES)

KINDS = {
    'error': {
        'title':      'SQL injection (database error)',
        'confidence': 'firm',
    },
    'boolean': {
        'title':      'SQL injection (true/false inference)',
        'confidence': 'firm',
    },
    'time': {
        'title':      'SQL injection (time-based blind)',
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
    title = 'SQL injection'
    description = 'Sends each parameter the crawl found, and each JSON body field seen in traffic, a quote-closing value and always-true against always-false conditions, and reports where the answers show the value reaching a SQL query.'
    consumes = ('endpoints', 'forms', 'form_defaults', 'parameter_values', 'path_points')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report SQL injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by kind.
        """

        values = {(row['method'], row['path'], row['parameter']): row['value'] for row in context.consume('parameter_values')}
        form_defaults = {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in context.consume('form_defaults')}
        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, values, MAX_PARAMETERS, context.consume('path_points'), context.inputs.get('json_points') or [], form_defaults)

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'error': 0, 'boolean': 0, 'time': 0}
        reported: set = set()

        await context.log(f'Testing {len(items)} parameters for database injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = request.get('headers') or (FORM if request.get('body') is not None else None)

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def timed(method: str, request: Dict[str, Any]) -> Optional[float]:
            async with semaphore:
                headers = request.get('headers') or (FORM if request.get('body') is not None else None)
                start = time.monotonic()

                try:
                    answer = await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

                except ScanStopped:
                    raise

                except Exception:
                    return None

                if answer.get('error') and not answer.get('status_code'):
                    return None

                return time.monotonic() - start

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
            reported.add((item['method'], item['affected_url'], item['parameter']))
            detail = f'the database reported a {meaning} syntax error that its normal value did not' if result == 'error' else meaning

            await report(item['method'], item['affected_url'], item['parameter'], result, detail)

        async def report(method: str, url: str, parameter: str, result: str, detail: str) -> None:
            await context.report(FindingReport(
                title              = KINDS[result]['title'],
                severity           = 'high',
                affected_url       = url,
                affected_parameter = parameter,
                cwe_id             = 'CWE-89',
                confidence         = KINDS[result]['confidence'],
                description        = f'The parameter `{parameter}` reaches a SQL query: {detail}. A crafted value could read or change data the query touches. Found by how the application answered, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'injection': {'parameter': parameter, 'method': method, 'reading': result}},
            ))

        async def time_check(item: Dict[str, Any]) -> None:
            key = (item['method'], item['affected_url'], item['parameter'])

            if key in reported:
                return

            async def delays(sleep_request: Dict[str, Any]) -> bool:
                slow = await timed(item['method'], sleep_request)

                if slow is None or slow < timing.CONFIRM_MIN:
                    return False

                control = await timed(item['method'], item['control'])

                return control is not None and timing.reproduced(slow, control)

            for sleep in item['sleeps']:
                # Confirm twice: a single slow answer could be a coincidental
                # stall, but a delay that follows the payload both times does not.
                if await delays(sleep) and await delays(sleep) and key not in reported:
                    reported.add(key)
                    state['time'] += 1
                    await report(item['method'], item['affected_url'], item['parameter'], 'time', 'it answered slowly only when the value asked the database to wait, and quickly for a harmless value')
                    return

        await asyncio.gather(*(check(item) for item in items))

        time_items = time_plan(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, form_defaults)
        await asyncio.gather(*(time_check(item) for item in time_items))

        await context.log(f'SQL injection: {state["error"]} by error, {state["boolean"]} by true/false, {state["time"]} by delay, in {state["checked"]} parameters')

        return state
