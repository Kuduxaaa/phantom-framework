"""
Crawler engine.

Discovers same-origin pages, query parameters and GET forms, and publishes
them as `endpoints` (injection paths) for later stages.
"""

from typing import Any, Dict

from app.core.exceptions import PhantomError
from app.core.scanners.crawler import Crawler
from app.engines.base import Engine, ScanContext
from app.engines.registry import engine_registry


LOST_PAGES = 3
"""
Pages answering a signed-in scan with the sign-in page before it says that
the session does not work.
"""


@engine_registry.register
class CrawlerEngine(Engine):
    """
    Same-origin crawler producing injection points.
    """

    name = 'crawler'
    title = 'Crawler'
    description = 'Follows same-origin links, script paths and API descriptions, and collects parameters and GET forms as injection points.'
    produces = ('endpoints',)

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Crawl from the scan's base URL.

        Args:
            context: Shared scan context.

        Returns:
            Pages crawled, parameters and forms found.
        """

        options = context.config.get('crawl', {})
        max_pages = int(options.get('max_pages', 100))

        crawler = Crawler(
            http_client = context.http,
            max_depth   = int(options.get('depth', 3)),
            max_pages   = max_pages,
            concurrency  = int(context.config.get('http', {}).get('concurrency', 10)),
            api_metadata = bool(options.get('api_metadata', True)),
        )

        await context.log(f'Crawling {context.base_url} (depth {crawler.max_depth}, up to {max_pages} pages)')

        seen = await self._pages(context, options)
        known = context.inputs.get('known', [])

        if known:
            await context.log(f'Starting also from {len(known)} pages of this site in your history')

        result = await crawler.crawl(context.base_url, seeds=[*(seen.urls if seen else []), *known], forms=seen.forms if seen else None)
        endpoints = result.get('injection_paths', [])

        context.publish('endpoints', endpoints)

        await context.progress(self.name, result['pages_crawled'], result['pages_crawled'])
        await context.log(
            f'{result["pages_crawled"]} of {result["addresses_tried"]} addresses tried could be read, found {result["parameters"]} parameters '
            f'and {result["forms_found"]} forms'
            + (f'; read {result["api_documents"]} API description(s)' if result.get('api_documents') else '')
        )

        lost = result['sent_to_sign_in'] if context.http.with_session else 0

        if context.http.spared:
            await context.log(f'Left {", ".join(sorted(context.http.spared)[:5])} alone, to stay signed in')

        if lost >= LOST_PAGES:
            await context.log(f'{lost} pages answered with the sign-in page: the session this scan was given does not work there. Sign in again, then re-run the scan', 'warn')

        return {
            'pages_crawled': result['pages_crawled'],
            'addresses_tried': result['addresses_tried'],
            'parameters':    result['parameters'],
            'forms':         result['forms_found'],
            'endpoints':     len(endpoints),
            'api_documents': result.get('api_documents', 0),
            **({'signed_out': lost} if lost >= LOST_PAGES else {}),
            **({'browser_pages': seen.pages, 'browser_urls': len(seen.urls)} if seen else {}),
        }

    async def _pages(self, context: ScanContext, options: Dict[str, Any]) -> Any:
        """
        What a browser finds in the pages once their JavaScript has run;
        None when it was not asked for or cannot run here.
        """

        browse = context.inputs.get('browse')

        if not options.get('browser'):
            return None

        if browse is None:
            await context.log('No browser here to run JavaScript with; reading the pages as they are sent', 'warn')

            return None

        limit = int(options.get('browser_pages', 15))
        await context.log(f'Reading up to {limit} of the pages in a browser, for what their JavaScript adds')

        try:
            seen = await browse(context.base_url, limit)

        except (PhantomError, OSError, TimeoutError) as error:
            await context.log(f'The browser stopped: {error}. Reading the pages as they are sent', 'warn')

            return None

        await context.log(f'The browser opened {seen.pages} pages and found {len(seen.urls)} addresses' + (f'; held back {seen.held} requests that change data' if seen.held else ''))

        return seen
