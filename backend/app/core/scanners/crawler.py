"""
Phantom Framework - Web Crawler

Discovers pages, URL parameters, and HTML forms on the target
for directed vulnerability scanning. Same-origin scripts are read for
the paths they name (single-page application routes and API calls), and
OpenAPI or Swagger documents (linked, named in a script, or at the
usual locations when `api_metadata` is on) for their GET parameters.
Only GET requests are sent, unless `menus` is on: then a form that is only a
menu (`menus.py`) is posted to learn the pages it opens.
"""

import asyncio
import re

from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs, quote_plus, urlunparse
from typing import Dict, Any, List, Set, Optional, Callable

from app.core.scanners.discovery import API_DOCUMENTS, ROBOTS, SITEMAPS, api_document, get_operations, robots_targets, script_bases, sitemap_locs
from app.core.scanners.forms import FormInventory, form_path
from app.core.scanners.menus import MAX_CHOICES, Menu, body_of, menu_of, probes
from app.core.scanners.script_reader import filled, read_script, xml_calls


IGNORED_EXTENSIONS = {
    '.jpg', '.jpeg', '.png', '.gif', '.svg', '.ico', '.webp', '.bmp',
    '.css', '.woff', '.woff2', '.ttf', '.eot', '.otf',
    '.pdf', '.zip', '.tar', '.gz', '.rar', '.7z',
    '.mp3', '.mp4', '.avi', '.mov', '.wmv', '.flv',
    '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
}


class LinkExtractor(HTMLParser):
    """
    Extract links and forms from HTML content.

    Parses anchor hrefs, form actions with their inputs,
    and resource URLs (script, img, link, iframe).
    """

    def __init__(self):
        super().__init__()
        self.links: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self.scripts_text: List[str] = []
        self.base = ''
        self._form: Optional[Dict[str, Any]] = None
        self._script: Optional[List[str]] = None
        self._owners: Dict[str, List[str]] = {}
        self._form_ids: Set[str] = set()
        self._list: Optional[Dict[str, Any]] = None
        self._text: Optional[List[str]] = None
        self._value: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        a = dict(attrs)

        if tag == 'a':
            href = a.get('href')
            if href:
                self.links.append(href)

        elif tag == 'base' and not self.base:
            self.base = a.get('href') or ''

        elif tag == 'form':
            owner = a.get('id')
            inputs = []
            if owner and owner not in self._form_ids:
                self._form_ids.add(owner)
                inputs = self._owners.setdefault(owner, [])
            self._form = {
                'action': (a.get('action') or '').strip(),
                'method': (a.get('method') or 'GET').strip().upper(),
                'inputs': inputs,
                'enctype': (a.get('enctype') or '').strip().lower(),
                'controls': [],
            }
            self.forms.append(self._form)

        elif tag in ('input', 'textarea', 'select', 'button'):
            name = a.get('name')
            if name and name.strip():
                if a.get('form'):
                    self._owners.setdefault(a['form'], []).append(name)
                elif self._form is not None:
                    self._form['inputs'].append(name)

            if self._form is not None:
                self._control(tag, a)

        elif tag == 'option' and self._list is not None:
            self._end_option()
            self._value = a.get('value')
            self._text = None if 'disabled' in a else []

        elif tag in ('script', 'img', 'link', 'iframe'):
            src = a.get('src') or a.get('href')
            if src:
                self.links.append(src)
            elif tag == 'script':
                self._script = []

    def handle_endtag(self, tag: str) -> None:
        if tag == 'script' and self._script is not None:
            self.scripts_text.append(''.join(self._script))
            self._script = None

        if tag in ('option', 'select', 'form'):
            self._end_option()

        if tag in ('select', 'form'):
            self._list = None

        if tag == 'button' and self._form is not None and self._form['controls'] and self._text is not None:
            self._form['controls'][-1]['label'] = ' '.join(''.join(self._text).split())
            self._text = None

        if tag == 'form' and self._form is not None:
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._script is not None:
            self._script.append(data)

        if self._text is not None:
            self._text.append(data)

    def _control(self, tag: str, a: Dict[str, Optional[str]]) -> None:
        """
        Keep a field of the open form with what a browser would send for it.
        """

        self._end_option()
        kind = (a.get('type') or ('submit' if tag == 'button' else 'text')).lower() if tag in ('input', 'button') else tag
        kind = 'submit' if kind == 'image' else 'select' if tag == 'select' and 'multiple' not in a else kind
        kind = 'other' if tag == 'select' and 'multiple' in a or a.get('form') else kind
        control = {'type': kind, 'name': a.get('name') or '', 'value': a.get('value') or '', 'label': '', 'options': []}
        self._form['controls'].append(control)
        self._list = control if tag == 'select' else None
        self._text = [] if tag == 'button' else None

    def _end_option(self) -> None:
        if self._list is not None and self._text is not None:
            label = ' '.join(''.join(self._text).split())
            self._list['options'].append((label if self._value is None else self._value, label))

        self._text = None if self._list is not None else self._text


class Crawler:
    """
    Asynchronous web crawler for endpoint discovery.

    Performs breadth-first crawling of the target to discover pages,
    URL parameters, and HTML forms. Returns injection paths that can
    be merged into signature templates for directed scanning.
    """

    def __init__(
        self,
        http_client,
        max_depth: int = 3,
        max_pages: int = 50,
        concurrency: int = 10,
        api_metadata: bool = True,
        after_batch: Optional[Callable] = None,
        menus: bool = False,
    ):
        """
        Initialize the crawler.

        Args:
            http_client: Shared HTTPClient instance for requests.
            max_depth: Maximum link depth to follow from start URL.
            max_pages: Maximum number of pages to fetch, not counting the
                usual locations `api_metadata` asks for.
            concurrency: Maximum concurrent HTTP requests.
            api_metadata: Also ask for an API description at the usual
                locations (`/openapi.json`, `/swagger.json`,
                `/v3/api-docs`).
            after_batch: Awaited with the requests just sent, `[(url,
                response)]`; returns the responses to go on with.
            menus: Post the choices of a form that is only a menu, to
                learn the pages it opens.
        """
        self.http_client = http_client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.concurrency = concurrency
        self.api_metadata = api_metadata
        self.after_batch = after_batch
        self.menus = menus
        self._api_documents = 0
        self._menus_seen: Dict[tuple, Dict[str, Any]] = {}
        self._menu_cut = False

        self._visited: Set[str] = set()
        self._guessed: Set[str] = set()
        self._answered = 0
        self._seen_params: Set[tuple] = set()
        self._injection_paths: List[str] = []
        self._param_values: Dict[tuple, str] = {}
        self._path_points: List[Dict[str, str]] = []
        self._cookies: Dict[str, str] = {}
        self._files: Set[str] = set()
        self._scripts_read = 0
        self._forms = FormInventory()
        self._get_forms: List[tuple[str, List[str], Optional[Dict[str, str]]]] = []
        self._form_defaults: Dict[tuple, Dict[str, str]] = {}
        self._xml_points: Dict[tuple, Dict[str, str]] = {}
        self._directories: Set[str] = set()
        self._base_netloc = ""

    async def crawl(
        self,
        start_url: str,
        on_page: Optional[Callable] = None,
        seeds: Optional[List[str]] = None,
        forms: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Crawl the target starting from start_url.

        Performs BFS traversal following same-origin links up to max_depth.
        Extracts URL parameters and form inputs as injection points.

        Args:
            start_url: The URL to start crawling from.
            on_page: Optional callback(url_path, link_count) called per page.
            seeds: Addresses known already (found by a browser).
            forms: Forms known already, `{path, method, inputs}`.

        Returns:
            Dictionary with crawl stats and discovered injection paths.
        """
        parsed = urlparse(start_url)
        self._base_netloc = parsed.netloc

        queue = [(start_url, 0), *((url, 1) for url in seeds or [] if self._should_follow(url))]
        for form in forms or []:
            path = form_path(start_url, start_url, form['path'])
            if path is not None:
                self._record_form(form['method'], path, form['inputs'])

        origin = f'{parsed.scheme}://{parsed.netloc}'

        if self.api_metadata:
            guesses = [f'{origin}{path}' for path in (*API_DOCUMENTS, ROBOTS, *SITEMAPS)]
            queue.extend((document, 1) for document in guesses)
            self._guessed.update(self._normalize(document) for document in guesses)
            self._directories.update(self._normalize(f'{origin}{path}') for path in (ROBOTS, *SITEMAPS))

        sem = asyncio.Semaphore(self.concurrency)

        while queue and self._room() > 0:
            batch = []

            while queue and len(batch) < self.concurrency and self._room() > 0:
                url, depth = queue.pop(0)
                norm = self._normalize(url)

                if norm in self._visited or depth > self.max_depth:
                    continue

                self._visited.add(norm)
                batch.append((url, depth))

            if not batch:
                break

            async def _fetch(u: str):
                async with sem:
                    return await self.http_client.request('GET', u)

            responses = await asyncio.gather(
                *[_fetch(url) for url, _ in batch]
            )

            if self.after_batch is not None:
                responses = await self.after_batch([(url, response) for (url, _), response in zip(batch, responses)])

            for (url, depth), response in zip(batch, responses):
                status = response.get('status_code', 0)
                self._record_cookies(response)

                # Follow redirects manually
                if status in (301, 302, 303, 307, 308):
                    location = self._get_header(response, 'location')
                    
                    if location:
                        redir = urljoin(url, location)
                        if self._should_follow(redir):
                            norm = self._normalize(redir)
                            if norm not in self._visited:
                                queue.append((redir, depth))
                    continue

                if response.get('error') or status == 0 or status >= 400:
                    continue

                self._answered += 1
                self._extract_params(url)
                self._extract_path_params(url)

                content_type = self._get_header(response, 'content-type').lower()
                body = response.get('body', '')

                if self._normalize(url) in self._directories:
                    self._read_directory(url, body, depth, queue)

                    continue

                if 'javascript' in content_type or urlparse(url).path.lower().endswith('.js'):
                    self._read_script(url, start_url, body, depth, queue)

                    continue

                if 'json' in content_type:
                    document = api_document(body)

                    if document is not None:
                        self._ingest_api(document)

                    continue

                if content_type and 'html' not in content_type:
                    continue
                extractor = LinkExtractor()
                try:
                    extractor.feed(body)
                except Exception:
                    continue

                # Enqueue discovered links
                new_links = 0
                for link in extractor.links:
                    full = urljoin(url, link)
                    if self._should_follow(full):
                        norm = self._normalize(full)
                        if norm not in self._visited:
                            queue.append((full, depth + 1))
                            new_links += 1

                # Record form inputs
                for form in extractor.forms:
                    path = form_path(start_url, response.get('url') or url, form['action'], extractor.base)
                    if path is not None:
                        self._record_form(form['method'], path, form['inputs'], form.get('controls'))
                        await self._read_menu(form, urljoin(url, path), depth, queue, sem)

                # Read inline scripts for the addresses they call (AJAX endpoints
                # named only in a page's own <script>, never in a .js file).
                for script_body in extractor.scripts_text:
                    if script_body.strip():
                        self._read_script(response.get('url') or url, start_url, script_body, depth, queue, inline=True)

                if on_page:
                    p = urlparse(url)
                    display = p.path + ('?' + p.query if p.query else '')
                    on_page(display, new_links)

        # Build injection paths from forms (GET only)
        self._extract_form_params()

        return {
            'pages_crawled': self._answered,
            'addresses_tried': len(self._visited),
            'parameters': len(self._seen_params),
            **self._forms.summary(len(self._seen_params)),
            'address_limit_reached': self._menu_cut or any(depth <= self.max_depth and self._normalize(url) not in self._visited for url, depth in queue),
            'api_documents': self._api_documents,
            'injection_paths': sorted(self._injection_paths),
            'visited_sample': sorted(self._visited)[:40],
            'probe_urls': self._probe_urls(),
            'parameter_values': [{'method': method, 'path': path, 'parameter': name, 'value': value} for (method, path, name), value in self._param_values.items()],
            'form_defaults': [{'method': method, 'path': path, 'defaults': defaults} for (method, path), defaults in self._form_defaults.items() if defaults],
            'xml_points': list(self._xml_points.values()),
            'path_points': self._path_points,
            'cookies': list(self._cookies.values()),
            'files': sorted(self._files),
            'scripts_read': self._scripts_read,
            'menus': [{'path': menu['path'], 'choices': menu['choices'], 'opened': menu['opened'], 'pages': menu['pages']} for menu in self._menus_seen.values()],
        }

    def _room(self) -> int:
        """
        How many more pages the limit allows. The usual locations asked on
        a guess do not count: they would use up a small limit before the
        first page the site links to.
        """

        return max(0, self.max_pages - len(self._visited - self._guessed))

    async def _read_menu(self, form: Dict[str, Any], action: str, depth: int, queue: List[tuple], sem: asyncio.Semaphore) -> None:
        """
        Queue the pages a menu opens. A few of its choices go first: only
        when one redirects to another page of this site, and none sets a
        cookie the site had not set before, are the others sent. The same
        list on another page is not sent again.
        """

        menu = menu_of(form)

        if menu is None:
            return

        seen = self._menus_seen.setdefault((menu.name, menu.choices), {'path': urlparse(action).path, 'choices': len(menu.choices), 'opened': False, 'pages': 0, 'tried': False})

        if not self.menus or seen['tried'] or depth + 1 > self.max_depth:
            return

        seen['tried'] = True
        first = probes(menu)
        pages: Set[str] = set()

        for value in first:
            page, changes = await self._choose(menu, value, action, sem)

            if changes:
                return

            if page:
                pages.add(page)

        if not pages:
            return

        seen['opened'] = True
        room = min(MAX_CHOICES, self._room())
        rest = [value for value, _label in menu.choices if value not in first]
        self._menu_cut = self._menu_cut or len(rest) > room

        for start in range(0, len(rest[:room]), self.concurrency):
            answers = await asyncio.gather(*[self._choose(menu, value, action, sem) for value in rest[:room][start:start + self.concurrency]])
            pages.update(page for page, _changes in answers if page)

            if any(changes for _page, changes in answers):
                break

        seen['pages'] = len(pages)
        queue.extend((page, depth + 1) for page in sorted(pages) if self._normalize(page) not in self._visited)

    async def _choose(self, menu: Menu, value: str, action: str, sem: asyncio.Semaphore) -> tuple[Optional[str], bool]:
        """
        Send one choice: the other page of this site it redirects to, and
        whether it set a cookie the site had not set before.
        """

        async with sem:
            response = await self.http_client.request('POST', action, headers={'Content-Type': 'application/x-www-form-urlencoded'}, body=body_of(menu, value), follow=False)

        names = {str(raw).split('=', 1)[0].strip() for raw in response.get('set_cookies') or []}
        changes = bool(names - set(self._cookies))
        location = self._get_header(response, 'location') if response.get('status_code') in (301, 302, 303) else ''
        page = urljoin(action, location) if location else ''

        if not page or not self._should_follow(page) or self._normalize(page) == self._normalize(action):
            return None, changes

        return page, changes

    def _read_script(self, url: str, start_url: str, body: str, depth: int, queue: List[tuple], inline: bool = False) -> None:
        """
        Read a script for what it names: the other scripts it loads (a
        bundle's chunks, followed and read too), the addresses it calls
        with their method and fields, and the files it links.

        A GET or an unmarked call becomes a page to crawl, so its query and
        identifier parameters are tested like any other. A call that changes
        data (POST, PUT, PATCH, DELETE) is written to the form inventory
        with its fields but never sent. Variables in an address stand in as
        1. Addresses on other hosts are left for the asset tools.

        `inline` reads a script written in a page: only the addresses it
        actually calls are kept, since a page's script also holds markup
        strings whose paths are not endpoints, and it is not counted as a
        separate script file.
        """

        if not inline:
            self._scripts_read += 1

        origin = f'{urlparse(url).scheme}://{urlparse(url).netloc}'
        named = read_script(body, url, start_url, tuple(script_bases(body, origin)), only_calls=inline)

        for script in named.scripts:
            if self._should_follow(script) and self._normalize(script) not in self._visited:
                queue.append((script, depth + 1))

        for call in named.calls:
            full = urljoin(url, filled(call.address))

            if call.method in (None, 'GET'):
                if self._should_follow(full) and self._normalize(full) not in self._visited:
                    queue.append((full, depth + 1))

                continue

            path = form_path(start_url, url, filled(call.address))

            if path is not None and (call.fields or call.query):
                self._record_form(call.method, path, [*call.fields, *call.query])

        for point in xml_calls(body, url):
            key = (point['method'], point['path'])

            if key not in self._xml_points and len(self._xml_points) < 50 and self._should_follow(urljoin(url, point['path'])):
                self._xml_points[key] = point

        for address in [*named.files, *([named.map] if named.map and self._is_same_origin(named.map) else [])]:
            if len(self._files) < 500:
                self._files.add(address)

    def _read_directory(self, url: str, body: str, depth: int, queue: List[tuple]) -> None:
        """
        Read a `robots.txt` or `sitemap.xml` for the addresses it names, and
        queue the same-origin ones to crawl. A path a `robots.txt` disallows
        is a hint about where the site keeps pages, so it is followed like
        any link; a sitemap a `robots.txt` points to, and a sitemap a sitemap
        index points to, are read the same way.
        """

        def enqueue(target: str, as_directory: bool) -> None:
            if not self._is_same_origin(target):
                return

            norm = self._normalize(target)

            if norm in self._visited:
                return

            if as_directory:
                self._directories.add(norm)
                queue.append((target, depth + 1))
            elif self._should_follow(target):
                queue.append((target, depth + 1))

        if urlparse(url).path.lower().endswith('robots.txt'):
            paths, sitemaps = robots_targets(body)

            for path in paths:
                enqueue(urljoin(url, path), as_directory=False)

            for sitemap in sitemaps:
                enqueue(urljoin(url, sitemap), as_directory=True)

            return

        for loc in sitemap_locs(body):
            target = urljoin(url, loc)
            nested = 'sitemap' in urlparse(target).path.lower() and target.lower().split('?', 1)[0].endswith('.xml')
            enqueue(target, as_directory=nested)

    _APIISH = ('/api', '/rest', '/v1', '/v2', '/graphql', '/gql', '/rpc')

    def _probe_urls(self) -> List[str]:
        """
        Addresses most likely to tell a signed-in visitor from a stranger: the
        ones the crawl read whose path names an API or that carry a query.
        A single-page application serves the same shell for every client
        route, so those never discriminate; an API endpoint answers by who is
        asking. Kept apart from the display sample, which is capped and sorted
        for people and so often holds only the shell routes.
        """

        chosen = [
            url for url in sorted(self._visited)
            if urlparse(url).query or any(mark in urlparse(url).path.lower() for mark in self._APIISH)
        ]

        return chosen[:60]

    def _record_cookies(self, response: Dict[str, Any]) -> None:
        """
        Remember each cookie a response sets, by name, so the security-header
        engine can check the flags of a cookie set anywhere in the crawl (a
        session cookie issued at login, say), not only on the landing page.
        """

        for raw in response.get('set_cookies') or []:
            name = str(raw).split(';', 1)[0].split('=', 1)[0].strip()

            if name and name not in self._cookies:
                self._cookies[name] = raw

    def _normalize(self, url: str) -> str:
        """
        Normalize a URL for deduplication (strip fragment).
        """
        
        parsed = urlparse(url)
        path = parsed.path or '/'
        
        return urlunparse((
            parsed.scheme, parsed.netloc, path,
            '', parsed.query, ''
        ))

    def _is_same_origin(self, url: str) -> bool:
        """
        Check if URL belongs to the same origin as the target.
        """
        
        return urlparse(url).netloc == self._base_netloc

    def _should_follow(self, url: str) -> bool:
        """
        Determine if a URL should be followed during crawling.
        """
        
        if not self._is_same_origin(url):
            return False

        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https', ''):
            return False

        path = parsed.path.lower()
        for ext in IGNORED_EXTENSIONS:
            if path.endswith(ext):
                return False

        return True

    @staticmethod
    def _get_header(response: Dict[str, Any], name: str) -> str:
        """
        Get a response header value (case-insensitive).
        """
        
        for k, v in response.get('headers', {}).items():
            if k.lower() == name.lower():
                return v
            
        return ''

    def _extract_params(self, url: str) -> None:
        """
        Extract query parameters from a URL as injection points.
        """
        
        parsed = urlparse(url)
        if not parsed.query:
            return

        params = parse_qs(parsed.query, keep_blank_values=True)

        for target_param in params:
            key = (parsed.path, target_param)
            if key in self._seen_params:
                continue
            self._seen_params.add(key)
            self._param_values[('GET', parsed.path, target_param)] = params[target_param][0] if params[target_param] else ''

            # Build injection path preserving other params
            parts = []
            for name, values in params.items():
                if name == target_param:
                    parts.append(f"{name}={{{{payload}}}}")
                else:
                    parts.append(f"{name}={values[0] if values else ''}")

            self._injection_paths.append(
                f"{parsed.path}?{'&'.join(parts)}"
            )

    _UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}')

    def _looks_like_id(self, segment: str) -> bool:
        """
        Whether a path segment looks like a record identifier a REST route
        puts into a query, rather than a fixed route word or a file.

        A number, a UUID, a long hex string (a hash or id) or a token that
        mixes letters and digits (`ab12`, `order-2024`) is treated as an id.
        A plain word (`about`, `users`, `v1`) or anything with a dot (a file)
        is left alone, so the scan does not probe every static route.
        """

        if not segment or '.' in segment:
            return False

        if segment.isdigit():
            return True

        low = segment.lower()

        if self._UUID.fullmatch(low):
            return True

        if len(low) >= 8 and all(character in '0123456789abcdef' for character in low):
            return True

        return len(segment) >= 4 and any(character.isdigit() for character in segment) and any(character.isalpha() for character in segment)

    def _extract_path_params(self, url: str) -> None:
        """
        Record identifier-like path segments as injection points: a value a
        REST route is likely to put straight into a query, like the `42` in
        `/product/42` or a hash or UUID in `/orders/<id>`. One route is one
        point, however many of its values the site links to.
        """

        parsed = urlparse(url)
        segments = parsed.path.split('/')

        for index, segment in enumerate(segments):
            if not self._looks_like_id(segment):
                continue

            template = '/'.join('{{payload}}' if position == index else part for position, part in enumerate(segments))
            key = ('path', template, index)

            if key in self._seen_params:
                continue

            self._seen_params.add(key)
            self._path_points.append({'method': 'GET', 'template': template, 'parameter': f'path{index}', 'value': segment})

    def _ingest_api(self, document: Dict[str, Any]) -> None:
        """
        Record the GET parameters an API document describes, like a GET
        form per operation.
        """

        self._api_documents += 1

        for path, names in get_operations(document):
            if names:
                self._get_forms.append((path, names, None))

    @staticmethod
    def _field_defaults(controls: Optional[List[Dict[str, Any]]]) -> Dict[str, str]:
        """
        The value a browser would send for a form's fixed controls: a submit
        button's own value and a select's first non-empty option. These let a
        later stage submit the form the way the page would, so a server that
        needs its submit button set ("Go", "Login") or a valid choice sees a
        request it acts on, not one it rejects. Free-text fields are left out;
        a co-field filler stands in for them.
        """

        out: Dict[str, str] = {}

        for control in controls or []:
            name = control.get('name')

            if not name:
                continue

            kind = control.get('type')

            if kind in ('submit', 'button', 'image') and control.get('value'):
                out[name] = control['value']
            elif kind == 'select':
                for value, _label in control.get('options') or []:
                    if value:
                        out[name] = value
                        break

        return out

    def _record_form(self, method: str, path: str, inputs: List[str], controls: Optional[List[Dict[str, Any]]] = None) -> None:
        """
        POST fields are observations only. They never become GET paths. A
        form parsed from HTML carries its controls, so the values its fixed
        fields would send are remembered for the stages that submit it.
        """

        method = method.strip().upper()
        defaults = self._field_defaults(controls) if controls is not None else {}

        if defaults:
            self._form_defaults[(method, path)] = {**self._form_defaults.get((method, path), {}), **defaults}

        self._forms.observe(method, path, inputs)

        if method == 'GET':
            self._get_forms.append((path, inputs, defaults if controls is not None else None))

    def _extract_form_params(self) -> None:
        """
        Extract GET form inputs as injection points.
        """
        
        for path, inputs, defaults in sorted(self._get_forms, key=lambda entry: entry[2] is None):
            for target_input in inputs:
                key = (path, target_input)
                if key in self._seen_params:
                    continue

                self._seen_params.add(key)
                parts = []

                for input_name in inputs:
                    if input_name == target_input:
                        parts.append(f"{input_name}={{{{payload}}}}")
                    elif defaults is None:
                        parts.append(f"{input_name}=")
                    else:
                        parts.append(f"{input_name}={quote_plus(defaults.get(input_name) or 'test')}")

                self._injection_paths.append(
                    f"{path}?{'&'.join(parts)}"
                )
