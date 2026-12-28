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

from typing import Any, Dict, List

from app.core.scanners import timing
from app.core.scanners.sqli import SUFFIXES, plan, verdict
from app.engines.base import Engine, FindingReport, ScanContext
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
    description = 'Sends each parameter the crawl found, each JSON body field seen in traffic and each cookie the session carries a quote-closing value and always-true against always-false conditions, and reports where the answers show the value reaching a SQL query.'
    consumes = ('endpoints', 'forms', 'form_defaults', 'parameter_values', 'path_points')
    produces = ('timing_baselines',)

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
        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, values, MAX_PARAMETERS, context.consume('path_points'), context.inputs.get('json_points') or [], form_defaults, context.cookies())

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'error': 0, 'boolean': 0, 'time': 0}
        baselines: List[Dict[str, Any]] = []

        await context.log(f'Testing {len(items)} parameters for database injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = request.get('headers') or (FORM if request.get('body') is not None else None)
                start = time.monotonic()
                response = await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

                # The time-based check needs how long the answer took; keep
                # what the client measured, else fall back to the wait here.
                # The error/true-false readings ignore it.
                if not response.get('elapsed'):
                    response = {**response, 'elapsed': time.monotonic() - start}

                return response

        def unread(response: Dict[str, Any]) -> bool:
            # A request that got no answer, a timeout above all, says
            # nothing about how long the database took.
            return bool(response.get('blocked') or (response.get('error') and not response.get('status_code')))

        async def timed(item: Dict[str, Any]) -> Any:
            # Only reached when no error or true/false reading fired, so this
            # is the blind case. A payload that sleeps only if it runs in the
            # query delays the answer; a control that sleeps for nothing does
            # not. Confirm the delay twice against one control before trusting
            # it, so a single slow answer is not a finding.
            for probe in item.get('timing', []):
                slow = await send(item['method'], probe['slow'])

                if unread(slow) or (slow.get('elapsed') or 0.0) < timing.CONFIRM_MIN:
                    continue

                control = await send(item['method'], probe['control'])
                again = await send(item['method'], probe['slow'])

                if unread(control) or unread(again):
                    continue

                baseline = control.get('elapsed') or 0.0

                if timing.reproduced(slow.get('elapsed') or 0.0, baseline) and timing.reproduced(again.get('elapsed') or 0.0, baseline):
                    return 'time', 'a time-delay payload (SLEEP, pg_sleep or WAITFOR) held the answer back while a harmless control came straight back, so the value runs inside a SQL query even though no error or page difference shows'

            return None

        async def sample(item: Dict[str, Any]) -> Any:
            requests = item['requests']
            baseline = await send(item['method'], requests['base'])
            answers = dict(zip(LABELS, await asyncio.gather(*(send(item['method'], requests[label]) for label in LABELS))))

            # Record the baseline response time for this parameter, so the
            # research model knows what a normal answer takes and can set a
            # `duration > X` DSL check that distinguishes a slow payload.
            elapsed = baseline.get('elapsed') or 0.0

            if elapsed:
                baselines.append({
                    'method':    item['method'],
                    'url':       item['affected_url'],
                    'parameter': item['parameter'],
                    'elapsed':   round(elapsed, 3),
                })

            return verdict(baseline, answers, item['value'])

        async def check(item: Dict[str, Any]) -> None:
            hit = await sample(item)

            if hit is not None:
                again = await sample(item)

                if again is None or again[0] != hit[0]:
                    hit = None

            if hit is None:
                hit = await timed(item)

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if hit is None:
                return

            result, meaning = hit
            state[result] += 1
            kind = KINDS[result]
            detail = f'the database reported a {meaning} syntax error that its normal value did not' if result == 'error' else meaning

            await context.report(FindingReport(
                title              = kind['title'],
                severity           = 'high',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-89',
                confidence         = kind['confidence'],
                description        = f'The parameter `{item["parameter"]}` reaches a SQL query: {detail}. A crafted value could read or change data the query touches. Found by how the application answered, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'injection': {'parameter': item['parameter'], 'method': item['method'], 'reading': result}},
            ))

        await asyncio.gather(*(check(item) for item in items))

        # Publish the timing baselines for the research engine: the normal
        # response time per endpoint the injection engine measured, so the
        # model can set a `duration > X` DSL check that distinguishes a slow
        # payload from a normal answer without re-measuring from scratch.
        context.publish('timing_baselines', baselines)

        await context.log(f'SQL injection: {state["error"]} by error, {state["boolean"]} by true/false, {state["time"]} by time delay, in {state["checked"]} parameters')

        return state
