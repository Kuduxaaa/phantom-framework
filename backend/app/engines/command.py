"""
Command-injection engine: the scanner's own time-based inference that a
parameter reaches an operating-system command, needing no signature.

It sends each parameter the crawl found a payload that tells the shell to
pause and reads how long the answer takes. A delay that follows the pausing
payload, not a zero-delay control, and holds on a second request is reported
as command injection. The pause fires only on a real injection, so a
parameter that is not injectable costs one quick extra request.
"""

import asyncio
import time

from typing import Any, Dict

from app.core.scanners.command import plan
from app.core.scanners.timing import CONFIRM_MIN, reproduced
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry

FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

REMEDIATION = 'Never pass user input to a shell. Call the program directly with an argument list and no shell, so the input can only ever be data, not a command; if a shell is unavoidable, allow only a strict known set of values. Escaping shell metacharacters is error-prone and not enough on its own.'


@engine_registry.register
class CommandEngine(Engine):
    """
    Time-based blind command-injection detector.
    """

    name = 'command'
    title = 'Command injection'
    description = 'Sends each parameter the crawl found a payload that makes the server pause on an operating-system command, and reports where the answer is held back, with no signature.'
    consumes = ('endpoints', 'forms', 'parameter_values')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report command injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by kind.
        """

        values = {(row['method'], row['path'], row['parameter']): row['value'] for row in context.consume('parameter_values')}
        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, values, MAX_PARAMETERS)

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'time': 0}

        await context.log(f'Testing {len(items)} parameters for command injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None
                start = time.monotonic()
                response = await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

                # The timing check needs how long the answer took; keep what
                # the client measured, else fall back to the wait here.
                if not response.get('elapsed'):
                    response = {**response, 'elapsed': time.monotonic() - start}

                return response

        async def timed(item: Dict[str, Any]) -> bool:
            # A payload that pauses the shell only if the value runs in a
            # command delays the answer; the zero-delay control does not.
            # Confirm the delay twice against one control before trusting it,
            # so a single slow answer is not a finding.
            for probe in item['timing']:
                slow = await send(item['method'], probe['slow'])

                if slow.get('blocked') or (slow.get('elapsed') or 0.0) < CONFIRM_MIN:
                    continue

                control = await send(item['method'], probe['control'])
                again = await send(item['method'], probe['slow'])

                if control.get('blocked') or again.get('blocked'):
                    continue

                baseline = control.get('elapsed') or 0.0

                if reproduced(slow.get('elapsed') or 0.0, baseline) and reproduced(again.get('elapsed') or 0.0, baseline):
                    return True

            return False

        async def check(item: Dict[str, Any]) -> None:
            hit = await timed(item)
            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if not hit:
                return

            state['time'] += 1

            await context.report(FindingReport(
                title              = 'Command injection (time-based blind)',
                severity           = 'critical',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-78',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` reaches an operating-system command: a payload that tells the shell to pause held the answer back while a harmless zero-delay control came straight back, and the delay held on a second request. A crafted value could run commands on the server. Found by how long the server took to answer, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'injection': {'parameter': item['parameter'], 'method': item['method'], 'reading': 'time'}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'Command injection: {state["time"]} by time delay, in {state["checked"]} parameters')

        return state
