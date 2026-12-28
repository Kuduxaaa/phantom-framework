"""
Crawler engine.

Publishes the passive form inventory separately from GET endpoint paths.
"""

from functools import partial
from urllib.parse import urljoin, urlsplit
from typing import Any, Dict, List, Optional, Tuple

from app.core.exceptions import PhantomError
from app.core.scanners.crawler import Crawler
from app.engines.base import Engine, ScanContext
from app.engines.registry import engine_registry
from app.engines.session_watch import SessionWatch



def session_probes(visited: list, injection_paths: list, base_url: str, limit: int = 12) -> list:
    """
    Pages to tell a signed-in visitor from a stranger, best first.

    The landing page is often the same for everyone (a shell, a login
    form), while an API or a deeper page answers by who is asking. So the
    pages the crawl reached are ordered with the telling ones first: those
    whose path names an API, then the deepest, then the rest. Injection
    paths stand in for their endpoints, their payload placeholder removed.

    Args:
        visited: Absolute URLs the crawl read.
        injection_paths: Paths like `/x?q={{payload}}` the crawl found.
        base_url: Address the scan starts from, for host and scheme.
        limit: Most URLs to return.

    Returns:
        Absolute URLs, each path once, telling ones first.
    """

    root = urlsplit(base_url)
    urls: list = []
    seen: set = set()

    for path in injection_paths:
        urls.append(urljoin(base_url, path.replace('{{payload}}', '1')))

    urls = [*visited, *urls]
    chosen: list = []

    def apiish(url: str) -> int:
        path = urlsplit(url).path.lower()

        return (0 if any(mark in path for mark in ('/api', '/v1', '/v2', '/graphql', '.json', '/rest')) else 1, -path.count('/'))

    for url in sorted(urls, key=apiish):
        parts = urlsplit(url)

        if parts.netloc != root.netloc:
            continue

        key = (parts.path, parts.query)

        if key not in seen:
            seen.add(key)
            chosen.append(url)

        if len(chosen) >= limit:
            break

    return chosen


@engine_registry.register
class CrawlerEngine(Engine):
    """
    Same-origin crawler producing injection points.
    """

    name = 'crawler'
    title = 'Crawler'
    description = 'Follows same-origin links, script paths and API descriptions, and collects parameters and GET forms as injection points.'
    produces = ('endpoints', 'forms', 'form_defaults', 'parameter_values', 'path_points', 'pages', 'cookies', 'files', 'xml_points')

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

        watch: Optional[SessionWatch] = context.inputs.get('watch')

        if watch is not None and watch.renew is None and context.http.with_session:
            await context.log('Reading one page at a time, to see exactly which one would end the session; a login recipe on the account lets the scan sign back in and go faster')

        crawler = Crawler(
            http_client = context.http,
            max_depth   = int(options.get('depth', 3)),
            max_pages   = max_pages,
            concurrency  = 1 if watch is not None and watch.renew is None else int(context.config.get('http', {}).get('concurrency', 10)),
            api_metadata = bool(options.get('api_metadata', True)),
            menus        = bool(options.get('menus', False)),
            after_batch  = partial(self._still_signed_in, context, watch) if watch is not None else None,
        )

        await context.log(f'Crawling {context.base_url} (depth {crawler.max_depth}, up to {max_pages} pages)')

        if watch is not None:
            await watch.learn([context.base_url])

        seen = await self._pages(context, options)
        known = context.inputs.get('known', [])
        archived = context.inputs.get('archived', [])

        if known:
            await context.log(f'Starting also from {len(known)} pages of this site in your history')

        if archived:
            await context.log(f'Starting also from {len(archived)} address{"" if len(archived) == 1 else "es"} a public web archive remembers')

        result = await crawler.crawl(context.base_url, seeds=[*(seen.urls if seen else []), *known, *archived], forms=seen.forms if seen else None)
        endpoints = result.get('injection_paths', [])

        context.publish('endpoints', endpoints)
        context.publish('forms', result['form_inventory'])
        context.publish('form_defaults', result.get('form_defaults', []))
        context.publish('parameter_values', result.get('parameter_values', []))
        context.publish('path_points', result.get('path_points', []))
        context.publish('pages', result.get('visited_sample', []))
        context.publish('cookies', result.get('cookies', []))
        context.publish('files', result.get('files', []))
        context.publish('xml_points', result.get('xml_points', []))

        await context.progress(self.name, result['pages_crawled'], result['pages_crawled'])
        await context.log(
            f'{result["pages_crawled"]} of {result["addresses_tried"]} addresses tried could be read, found {result["input_points"]} inputs '
            f'and {result["forms_found"]} forms'
            + (f'; read {result["api_documents"]} API description(s)' if result.get('api_documents') else '')
            + (f'; read {result["scripts_read"]} script(s)' if result.get('scripts_read') else '')
            + (f'; noted {len(result["files"])} file(s) to look at' if result.get('files') else '')
        )

        menus = result.get('menus', [])

        for menu in menus:
            if menu['opened']:
                await context.log(f'The menu on {menu["path"]} opened {menu["pages"]} pages')
            elif not crawler.menus:
                await context.log(f'{menu["path"]} has a menu of {menu["choices"]} choices that may open more pages. Turn on "Open the pages of menus" in a new scan to read them', 'warn')

        if context.http.spared:
            await context.log(f'Left {", ".join(sorted(context.http.spared)[:5])} alone, to stay signed in')

        if watch is not None and watch.marker is None:
            probes = session_probes([*result.get('probe_urls', []), *result.get('visited_sample', [])], endpoints, context.base_url)
            await watch.learn(probes, extra=len(probes))

        unsure = watch is not None and watch.marker is None

        if unsure:
            await context.log('The pages looked the same with the session of this scan and without it. It may have expired', 'warn')

        return {
            'pages_crawled': result['pages_crawled'],
            'addresses_tried': result['addresses_tried'],
            'parameters':    result['parameters'],
            'input_points':  result['input_points'],
            'forms':         result['forms_found'],
            'form_inventory': result['form_inventory'],
            **({'form_inventory_truncated': True} if result.get('form_inventory_truncated') else {}),
            'form_fields_by_method': result['form_fields_by_method'],
            'endpoints':     len(endpoints),
            'api_documents': result.get('api_documents', 0),
            'scripts_read':  result.get('scripts_read', 0),
            **({'menus': menus} if menus else {}),
            **({'files': len(result['files'])} if result.get('files') else {}),
            **({'address_limit_reached': True} if result['address_limit_reached'] else {}),
            **({'session_unsure': True} if unsure else {}),
            **({'browser_unavailable': True} if options.get('browser') and seen is None else {}),
            **({'browser_pages': seen.pages, 'browser_urls': len(seen.urls)} if seen else {}),
        }

    async def _still_signed_in(self, context: ScanContext, watch: SessionWatch, sent: List[Tuple[str, Dict[str, Any]]]) -> List[Dict[str, Any]]:
        """
        Check the session after a batch of pages. When it ended and can be
        renewed, the pages are asked again one at a time, which reads them
        signed in and shows which of them ends it.

        Raises:
            SessionLost: It ended and cannot be renewed.
        """

        responses = [response for _url, response in sent]

        if watch.marker is None:
            await watch.learn([url for url, response in sent if response.get('status_code') and not response.get('blocked')])

            return responses

        asked = [(url, response) for url, response in sent if not response.get('blocked')]

        if not asked or await watch.alive():
            return responses

        if watch.renew is None:
            await watch.lost([url for url, _response in asked])

            return responses

        await watch.lost([], ' while pages were read')
        responses = []

        for url, _response in sent:
            response = await context.http.request('GET', url)

            if not response.get('blocked') and not await watch.alive():
                await watch.lost([url])

            responses.append(response)

        return responses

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
