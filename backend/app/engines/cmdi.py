"""
OS command-injection engine: the scanner's own detection, needing no
signature.

For each parameter the crawl found it sends, after a command separator, a
request that asks the shell to echo a unique marker spelled so that only a
shell collapses it to its plain form (`app.core.scanners.cmdi`). A marker
that comes back whole means the parameter reached a command interpreter. The
payload runs only `echo`, so a hit proves the reach, not any damage.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.cmdi import plan, token, verdict
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

REMEDIATION = 'Never build a shell command from user input. Call the program directly with its arguments as a list (no shell), or if a shell is unavoidable, pass the input as a separate argument and never concatenate it into the command line. An allow-list of expected values helps, but is not enough on its own.'


@engine_registry.register
class CommandInjectionEngine(Engine):
    """
    Finds OS command injection by whether the shell runs an echoed marker.
    """

    name = 'cmdi'
    title = 'OS command injection'
    description = 'Sends each parameter the crawl found a value that, after a separator, asks the shell to echo a unique marker, and reports where the marker comes back, a sign the input reaches a command.'
    consumes = ('endpoints', 'forms', 'form_defaults')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report command injection.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and command injections found.
        """

        marker, spelled = token()
        form_defaults = {(str(row.get('method') or 'GET').upper(), str(row.get('path') or '')): row.get('defaults') or {} for row in context.consume('form_defaults')}
        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, spelled, form_defaults)

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'found': 0}

        await context.log(f'Testing {len(items)} parameters for command injection')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'))

        async def check(item: Dict[str, Any]) -> None:
            answers = await asyncio.gather(*(send(item['method'], request) for request in item['requests']))
            hit = next((marker for answer in answers if verdict(answer, marker)), None)

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if hit is None:
                return

            state['found'] += 1

            await context.report(FindingReport(
                title              = 'OS command injection',
                severity           = 'critical',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-78',
                confidence         = 'firm',
                description        = f'The parameter `{item["parameter"]}` reaches a shell command: after a command separator the server ran `echo` and the answer carried the marker it printed, which a bare reflection of the value could not. A crafted value could run commands on the host. Found by the marker the shell printed, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'command_injection': {'parameter': item['parameter'], 'method': item['method'], 'marker': marker}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'Command injection: {state["found"]} found in {state["checked"]} parameters')

        return state
