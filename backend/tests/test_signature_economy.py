"""
A scan does not repeat a request to an address that answered 404, and
leaves out the signatures of products the site does not run.
"""

import asyncio

from typing import Any, Dict, List, Optional

from app.core.scanners.missing import MissingPaths
from app.core.scanners.selection import PRODUCTS, answers_as, shown, split
from app.core.scanners.signature_scanner import SignatureScanner


BASE = 'http://lab.test'

WORDPRESS = next(product for product in PRODUCTS if product.name == 'WordPress')

JOOMLA = next(product for product in PRODUCTS if product.name == 'Joomla')


class Site:
    """
    A site of fixed pages that counts what it is asked; anything else is 404.
    """

    def __init__(self, pages: Optional[Dict[str, Any]] = None):
        self.pages = pages or {}
        self.asked: List[str] = []

    async def request(self, method: str, url: str, **_: Any) -> Dict[str, Any]:
        path = url.removeprefix(BASE)
        self.asked.append(f'{method} {path}')
        status, body = self.pages.get(path.partition('?')[0], (404, 'Not Found'))

        return {'status_code': status, 'headers': {'content-type': 'text/html'}, 'body': body}

    async def close(self) -> None:
        return None


def signature(path: str, method: str = 'POST', words: int = 6) -> Dict[str, Any]:
    return {
        'id':       'login-guess',
        'name':     'Login guess',
        'severity': 'high',
        'requests': [{
            'method':   method,
            'path':     [path],
            'body':     'pwd={{password}}',
            'payloads': {'password': [f'guess{number}' for number in range(words)]},
            'matchers': [{'type': 'word', 'words': ['welcome back']}],
        }],
    }


def run(site: Site, definition: Dict[str, Any], missing: Optional[MissingPaths]) -> Dict[str, Any]:
    return asyncio.run(SignatureScanner(http_client=site, missing=missing).scan_with_signature(definition, BASE))


def test_a_payload_list_stops_at_an_address_that_is_not_there() -> None:
    site = Site()
    missing = MissingPaths(BASE)

    run(site, signature('/wp-login.php'), missing)

    assert site.asked == ['POST /wp-login.php']
    assert missing.spared == 5

    run(site, signature('/wp-login.php?action=lostpassword'), missing)

    assert len(site.asked) == 1 and missing.spared == 11

    run(site, signature('/wp-login.php', method='GET'), missing)

    assert site.asked[1:] == ['GET /wp-login.php']

    every = Site()
    run(every, signature('/wp-login.php'), None)

    assert len(every.asked) == 6


def test_a_page_of_the_site_is_always_asked() -> None:
    crawled = Site()
    run(crawled, signature('/search?q=1'), MissingPaths(BASE, ['/search?q={{payload}}']))

    assert len(crawled.asked) == 6

    memory = MissingPaths(BASE)
    memory.learn('GET', f'{BASE}/item', {'status_code': 404, 'body': 'x'})
    memory.learn('POST', f'{BASE}/item', {'status_code': 200, 'body': 'ok'})

    assert memory.answer('GET', f'{BASE}/item?id=2') is None
    assert memory.answer('GET', f'{BASE}/other') is None

    memory.learn('GET', f'{BASE}/gone', {'status_code': 0, 'error': 'timeout'})

    assert memory.answer('GET', f'{BASE}/gone') is None and len(memory) == 0


def test_signatures_of_products_the_site_does_not_run_are_left_out() -> None:
    def entry(name: str, *tags: str) -> Dict[str, Any]:
        return {'pk': name, 'definition': {'id': name, 'tags': list(tags)}}

    library = [entry('wp-plugin-x', 'cve', 'wordpress', 'wp-plugin'), entry('joomla-y', 'joomla', 'sqli'), entry('env-file', 'exposure'), entry('cms-any', 'wordpress', 'joomla')]

    kept, left = split(library, [WORDPRESS])

    assert [item['pk'] for item in kept] == ['joomla-y', 'env-file', 'cms-any'] and left == {'WordPress': 1}

    kept, left = split(library, [WORDPRESS, JOOMLA])

    assert [item['pk'] for item in kept] == ['env-file'] and left == {'WordPress': 2, 'Joomla': 1}
    assert split(library, []) == (library, {})


def test_a_product_is_seen_in_what_the_site_sent_or_at_its_own_address() -> None:
    plain = {'status_code': 200, 'headers': {'server': 'Apache'}, 'body': '<a href="/sqli_2.php">', 'set_cookies': ['PHPSESSID=1']}

    assert not shown(WORDPRESS, [plain], ['/sqli_2.php?title={{payload}}'])
    assert shown(WORDPRESS, [{**plain, 'body': '<link href="/wp-content/themes/a/style.css">'}], [])
    assert shown(WORDPRESS, [{**plain, 'headers': {'link': '<http://x/wp-json/>; rel="https://api.w.org/"'}}], [])
    assert shown(WORDPRESS, [{**plain, 'set_cookies': ['wordpress_test_cookie=WP']}], [])
    assert shown(WORDPRESS, [plain], ['/blog/wp-content/uploads/a.png'])
    assert shown(JOOMLA, [plain], ['/index.php?option=com_content&id={{payload}}'])

    assert not answers_as(WORDPRESS, {'status_code': 404, 'body': 'Not Found'})
    assert not answers_as(WORDPRESS, {'status_code': 200, 'body': 'Our shop'})
    assert answers_as(WORDPRESS, {'status_code': 200, 'body': '<input id="wp-submit">'})
    assert answers_as(WORDPRESS, {'status_code': 0, 'error': 'timeout'})
