"""
OS command-injection engine: the scanner's own detection, needing no
signature.

For each parameter the crawl found it looks for a command interpreter three
ways (`app.core.scanners.cmdi`):

- Output. After a separator it asks the shell to echo a marker spelled so
  only a shell collapses it to its plain form, so a reflection cannot pass
  for a hit.
- Out-of-band. It asks the shell to fetch a one-time callback URL; a request
  reaching it proves the value ran even with no output (blind).
- Time. It asks the shell to wait; a delay that follows the payload and not a
  harmless control proves the value ran with no output and no callback.

Every payload only echoes, fetches a callback or waits — none acts on the
host.
"""

import asyncio
import time

from typing import Any, Dict, Optional

from app.core.scanners import timing
from app.core.scanners.cmdi import build, oob_payloads, payloads, points, sleep_payloads, token, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.http import ScanStopped
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

OOB_WAIT = 6.0

TITLES = {
    'output': 'OS command injection',
    'time':   'OS command injection (blind, time-based)',
    'oob':    'OS command injection (blind, out-of-band)',
}

REMEDIATION = 'Never build a shell command from user input. Call the program directly with its arguments as a list (no shell), or if a shell is unavoidable, pass the input as a separate argument and never concatenate it into the command line. An allow-list of expected values helps, but is not enough on its own.'


@engine_registry.register
class CommandInjectionEngine(Engine):
    """
    Finds OS command injection by an echoed marker, a callback, or a delay.
    """

    name = 'cmdi'
    title = 'OS command injection'
    description = 'Asks each parameter the crawl found to echo a marker, fetch a one-time callback, or wait, and reports where the shell obeys, a sign the input reaches a command.'
    consumes = ('endpoints', 'forms', 'form_defaults')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report command injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and findings by reading.
        """

        marker, spelled = token()
        form_defaults = {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in context.consume('form_defaults')}
        items = points(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, form_defaults)

        oob = context.inputs.get('oob')
        oob_ready = oob is not None and oob.available

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'output': 0, 'time': 0, 'oob': 0}
        reported: set = set()

        await context.log(f'Testing {len(items)} parameters for command injection')
        await context.progress(self.name, 0, max(1, len(items)))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def timed(method: str, request: Dict[str, Any]) -> Optional[float]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None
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

        async def report(item: Dict[str, Any], reading: str, detail: str) -> None:
            key = (item['method'], item['affected_url'], item['parameter'])

            if key in reported:
                return

            reported.add(key)
            state[reading] += 1

            await context.report(FindingReport(
                title              = TITLES[reading],
                severity           = 'critical',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-78',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` reaches a shell command: {detail}. A crafted value could run commands on the host. Found by the shell\'s own behaviour, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'command_injection': {'parameter': item['parameter'], 'method': item['method'], 'reading': reading}},
            ))

        async def inband(item: Dict[str, Any]) -> None:
            answers = await asyncio.gather(*(send(item['method'], build(item['point'], payload)) for payload in payloads(spelled)))
            state['checked'] += 1
            await context.progress(self.name, state['checked'], max(1, len(items)))

            if any(verdict(answer, marker) for answer in answers):
                await report(item, 'output', 'after a separator the shell ran `echo` and the answer carried the collapsed marker a reflection could not')

        async def time_check(item: Dict[str, Any]) -> None:
            key = (item['method'], item['affected_url'], item['parameter'])

            if key in reported:
                return

            async def delays(payload: str) -> bool:
                slow = await timed(item['method'], build(item['point'], payload))

                if slow is None or slow < timing.CONFIRM_MIN:
                    return False

                control = await timed(item['method'], build(item['point'], 'phantom'))

                return control is not None and timing.reproduced(slow, control)

            for payload in sleep_payloads():
                # Confirm twice: a single slow answer could be a coincidental
                # stall, but a delay that follows the payload both times does not.
                if await delays(payload) and await delays(payload) and key not in reported:
                    await report(item, 'time', 'it answered slowly only when the value asked the shell to wait, and quickly for a harmless value')
                    return

        async def oob_fire(item: Dict[str, Any]) -> Any:
            mark = oob.mint(f'cmdi {item["method"]} {item["affected_url"]} {item["parameter"]}')
            await asyncio.gather(*(send(item['method'], build(item['point'], payload)) for payload in oob_payloads(oob.url(mark))))

            return item, mark

        await asyncio.gather(*(inband(item) for item in items))
        await asyncio.gather(*(time_check(item) for item in items))

        if oob_ready:
            pending = [item for item in items if (item['method'], item['affected_url'], item['parameter']) not in reported]
            fired = await asyncio.gather(*(oob_fire(item) for item in pending))
            waited = await asyncio.gather(*(oob.wait(mark, OOB_WAIT) for _, mark in fired))

            for (item, _mark), interactions in zip(fired, waited):
                if interactions:
                    await report(item, 'oob', 'a request reached the one-time callback when the value asked the shell to fetch it')

        await context.log(f'Command injection: {state["output"]} by output, {state["time"]} by delay, {state["oob"]} by callback, in {state["checked"]} parameters')

        return state
