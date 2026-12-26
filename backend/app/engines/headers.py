"""
Security-header engine: the scanner's own reading of a response's safety
headers and cookies, needing no signature.

It fetches the target once and reports the headers it declares missing or
off and the cookies it sets without `Secure`, `HttpOnly` or `SameSite`. It
also reads the cookies the crawl saw on every other response, so a session
cookie set only at login is checked too. Nothing is sent to provoke the
answer, so the check cannot harm the site. The reading is done by
`app.core.scanners.headers`.
"""

from typing import Any, Dict

from app.core.scanners.headers import assess, assess_cookies
from app.engines.base import Engine, FindingReport, ScanContext
from app.engines.registry import engine_registry


@engine_registry.register
class HeadersEngine(Engine):
    """
    Reports missing security headers and insecure cookie flags.
    """

    name = 'headers'
    title = 'Security headers'
    description = 'Reads the target\'s response for missing security headers and cookies set without the Secure, HttpOnly or SameSite flags, across every response the crawl saw.'
    consumes = ('cookies',)

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Fetch the target once and report what its headers declare.

        Args:
            context: Shared scan context.

        Returns:
            How many weaknesses were reported.
        """

        await context.progress(self.name, 0, 1)
        response = await context.http.request('GET', context.base_url, follow=True)

        if not response.get('status_code') or response.get('blocked'):
            await context.log('Could not read the target to check its security headers', 'warn')
            await context.progress(self.name, 1, 1)

            return {'checked': 0, 'reported': 0}

        url = response.get('url') or context.base_url
        issues = assess(url, response.get('headers', {}), response.get('set_cookies', []))

        seen = {issue['key'] for issue in issues}

        for issue in assess_cookies(context.base_url, context.consume('cookies')):
            if issue['key'] not in seen:
                seen.add(issue['key'])
                issues.append(issue)

        for issue in issues:
            await context.report(FindingReport(
                title              = issue['title'],
                severity           = issue['severity'],
                affected_url       = url.split('?', 1)[0],
                affected_parameter = issue['parameter'],
                cwe_id             = issue['cwe'],
                confidence         = 'firm',
                description        = issue['description'] + ' Read from the response itself, not from a signature.',
                remediation        = issue['remediation'],
                evidence           = {'headers': issue['evidence']},
            ))

        await context.progress(self.name, 1, 1)
        await context.log(f'Security headers: {len(issues)} weakness(es) in the target\'s response')

        return {'checked': 1, 'reported': len(issues)}
