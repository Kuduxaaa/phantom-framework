"""
Open-redirect engine: the scanner's own inference that a parameter decides
where a redirect sends the browser, needing no signature.

For each parameter the crawl found it sends a canary address on an
unrelated host and reads the answer's `Location` header. A redirect that
resolves to the canary host is reported as an open redirect
(`app.core.scanners.redirect`): the parameter steers the browser to a site
the application never chose. The redirect is never followed.
"""

import asyncio

from typing import Any, Dict

from app.core.scanners.redirect import PAYLOADS, body_target, plan, verdict
from app.core.scanners.reflection import defaults_map
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


FORM = {'Content-Type': 'application/x-www-form-urlencoded'}

MAX_PARAMETERS = 60

LABELS = tuple(label for label, _ in PAYLOADS)

REMEDIATION = 'Do not put a user-supplied value in a redirect target. Redirect to a fixed path, or map the value to an allow-list of known destinations and reject anything else. If an absolute URL is unavoidable, accept only your own hosts.'


@engine_registry.register
class RedirectEngine(Engine):
    """
    Finds open redirects by whether a parameter steers the Location header.
    """

    name = 'redirect'
    title = 'Open redirect'
    description = 'Sends each parameter the crawl found a canary address on an unrelated host and reports where the answer redirects the browser to that host.'
    consumes = ('endpoints', 'forms', 'form_defaults')

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Probe every discovered parameter and report open redirects.

        Args:
            context: Shared scan context.

        Returns:
            Parameters checked and open redirects found.
        """

        items = plan(context.consume('endpoints'), context.consume('forms'), context.base_url, MAX_PARAMETERS, defaults_map(context.consume('form_defaults')))

        concurrency = max(1, int(context.config.get('http', {}).get('concurrency', 10)) // 2)
        semaphore = asyncio.Semaphore(concurrency)
        state = {'checked': 0, 'found': 0}

        await context.log(f'Testing {len(items)} parameters for open redirect')
        await context.progress(self.name, 0, len(items))

        async def send(method: str, request: Dict[str, Any]) -> Dict[str, Any]:
            async with semaphore:
                headers = FORM if request.get('body') is not None else None

                return await context.http.request(method, request['url'], headers=headers, body=request.get('body'), follow=False)

        async def check(item: Dict[str, Any]) -> None:
            answers = await asyncio.gather(*(send(item['method'], item['requests'][label]) for label in LABELS))
            zipped = list(zip(LABELS, answers))
            header_hit = any(verdict(item['requests'][label]['url'], answer) for label, answer in zipped)
            body_hit = header_hit or any(body_target(answer) for _, answer in zipped)

            state['checked'] += 1
            await context.progress(self.name, state['checked'], len(items))

            if not body_hit:
                return

            state['found'] += 1

            if header_hit:
                vector = 'a redirect the application returned'
                confidence = 'firm'
            else:
                vector = 'a meta refresh or script in the page that sends the browser on'
                confidence = 'tentative'

            await context.report(FindingReport(
                title              = 'Open redirect',
                severity           = 'medium',
                affected_url       = item['affected_url'],
                affected_parameter = item['parameter'],
                cwe_id             = 'CWE-601',
                confidence         = confidence,
                description        = f'The parameter `{item["parameter"]}` controls where the application redirects the browser: a crafted value sent it to an unrelated host. An attacker can use the link, which carries the application\'s own address, to send a victim to a phishing page or to leak a token in the referrer. Found by {vector}, not by a signature.',
                remediation        = REMEDIATION,
                evidence           = {'redirect': {'parameter': item['parameter'], 'method': item['method'], 'vector': 'header' if header_hit else 'body'}},
            ))

        await asyncio.gather(*(check(item) for item in items))
        await context.log(f'Open redirect: {state["found"]} found in {state["checked"]} parameters')

        return state
