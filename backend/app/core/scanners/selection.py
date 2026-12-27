"""
Leave out the signatures of products a site does not run.

A large part of a signature library is written for one product: more than
a thousand community signatures only make sense on a WordPress site. Run
against anything else, each of them asks for addresses that are not
there. Before the signatures start, the scan looks for a short list of
such products, and leaves out the signatures tagged for the ones it did
not find.

Only products of this list are ever left out, and only when two things
agree: nothing the site sent (headers, cookies, the start page, the
addresses the crawler found) shows the product, and the product's own
well-known address does not answer as that product. A signature without
a product tag always runs, and so does every signature when the scan
names its signatures by id or asks for all of them.
"""

import re

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Pattern, Sequence, Tuple


@dataclass(frozen=True)
class Product:
    """
    One product signatures are written for.

    Attributes:
        name: Display name.
        tags: Signature tags that mean "only for this product".
        body: What a page of the product contains.
        header: What its response headers contain, as `name: value` lines.
        cookie: The names of the cookies it sets.
        path: The addresses a site running it links to.
        probe: A well-known address of the product, asked for when
            nothing else showed it; None when it has none worth asking.
        answer: What that address contains when the product is there.
    """

    name:   str
    tags:   FrozenSet[str]
    body:   Optional[Pattern[str]] = None
    header: Optional[Pattern[str]] = None
    cookie: Optional[Pattern[str]] = None
    path:   Optional[Pattern[str]] = None
    probe:  Optional[str] = None
    answer: Optional[Pattern[str]] = None


def _re(pattern: str) -> Pattern[str]:
    return re.compile(pattern, re.I)


PRODUCTS: Tuple[Product, ...] = (
    Product(
        name   = 'WordPress',
        tags   = frozenset({'wordpress', 'wp', 'wp-plugin', 'wp-theme', 'woocommerce', 'wpscan'}),
        body   = _re(r'/wp-(?:content|includes)/|name="generator" content="WordPress'),
        header = _re(r'^link: .*api\.w\.org|^x-pingback: .*xmlrpc\.php|^x-powered-by: .*wordpress'),
        cookie = _re(r'^wordpress_|^wp-settings-'),
        path   = _re(r'^/(?:[^/?]+/)?wp-(?:content|includes|admin|json)/|/wp-login\.php|/xmlrpc\.php'),
        probe  = '/wp-login.php',
        answer = _re(r'wp-submit|wordpress|user_login'),
    ),
    Product(
        name   = 'Joomla',
        tags   = frozenset({'joomla'}),
        body   = _re(r'name="generator" content="Joomla|/media/(?:jui|system)/js/|/components/com_'),
        cookie = _re(r'^joomla_'),
        path   = _re(r'[?&]option=com_|^/administrator/|^/components/com_'),
        probe  = '/administrator/',
        answer = _re(r'joomla'),
    ),
    Product(
        name   = 'Drupal',
        tags   = frozenset({'drupal'}),
        body   = _re(r'name="generator" content="Drupal|Drupal\.settings|data-drupal-|/sites/(?:default|all)/'),
        header = _re(r'^x-drupal-|^x-generator: .*drupal'),
        path   = _re(r'^/sites/(?:default|all)/|^/core/misc/'),
        probe  = '/user/login',
        answer = _re(r'drupal'),
    ),
    Product(
        name   = 'Magento',
        tags   = frozenset({'magento'}),
        body   = _re(r'/static/version\d+/frontend/|Mage\.Cookies|/skin/frontend/|text/x-magento-init'),
        cookie = _re(r'^mage-|^X-Magento-'),
        header = _re(r'^x-magento-'),
    ),
    Product(
        name   = 'PrestaShop',
        tags   = frozenset({'prestashop'}),
        body   = _re(r'name="generator" content="PrestaShop|var prestashop\b|/modules/ps_'),
        cookie = _re(r'^PrestaShop-'),
        header = _re(r'^powered-by: .*prestashop'),
    ),
    Product(
        name   = 'TYPO3',
        tags   = frozenset({'typo3'}),
        body   = _re(r'name="generator" content="TYPO3|/typo3conf/|/typo3temp/'),
        path   = _re(r'^/typo3(?:conf|temp)?/'),
    ),
    Product(
        name   = 'Moodle',
        tags   = frozenset({'moodle'}),
        body   = _re(r'name="keywords" content="moodle|/theme/yui_combo\.php|M\.cfg\s*='),
        cookie = _re(r'^MoodleSession'),
    ),
    Product(
        name   = 'OpenCart',
        tags   = frozenset({'opencart'}),
        body   = _re(r'catalog/view/theme/|index\.php\?route=common/home'),
        cookie = _re(r'^OCSESSID$'),
        path   = _re(r'[?&]route=(?:common|product|account)/'),
    ),
)


def header_lines(response: Dict[str, Any]) -> str:
    """
    A response's headers as lower-case `name: value` lines.
    """

    return '\n'.join(f'{str(name).lower()}: {value}' for name, value in (response.get('headers') or {}).items())


def cookie_names(response: Dict[str, Any]) -> List[str]:
    """
    The names of the cookies a response sets; values are never read.
    """

    return [str(line).split('=', 1)[0].strip() for line in response.get('set_cookies') or []]


def shown(product: Product, responses: Sequence[Dict[str, Any]], paths: Iterable[str]) -> bool:
    """
    Whether what the site already sent shows a product.

    Args:
        product: The product.
        responses: Answers the scan already has (the start page).
        paths: Addresses the crawler found.
    """

    for response in responses:
        if product.body is not None and product.body.search(str(response.get('body') or '')):
            return True

        if product.header is not None and any(product.header.search(line) for line in header_lines(response).split('\n')):
            return True

        if product.cookie is not None and any(product.cookie.search(name) for name in cookie_names(response)):
            return True

    return product.path is not None and any(product.path.search(path) for path in paths if isinstance(path, str))


def answers_as(product: Product, response: Dict[str, Any]) -> bool:
    """
    Whether the answer of a product's well-known address is the product.
    A failed request counts as the product: no answer is no evidence.
    """

    status = response.get('status_code')

    if not status:
        return True

    if status == 404:
        return False

    return product.answer is None or product.answer.search(str(response.get('body') or '')) is not None or shown(product, [response], ())


def tags_of(definition: Dict[str, Any]) -> FrozenSet[str]:
    """
    The tags of a prepared signature, lower-cased.
    """

    tags = definition.get('tags') or (definition.get('info') or {}).get('tags') or []

    if isinstance(tags, str):
        tags = tags.split(',')

    return frozenset(str(tag).strip().lower() for tag in tags)


def split(signatures: List[Dict[str, Any]], absent: Sequence[Product]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """
    The signatures to run, and how many were left out for each product.

    A signature tagged for several products runs when any of them may be
    there.

    Args:
        signatures: Prepared signatures (`definition` holds the tags).
        absent: Products the site does not run.
    """

    if not absent:
        return signatures, {}

    kept: List[Dict[str, Any]] = []
    left: Dict[str, int] = {}

    for entry in signatures:
        tags = tags_of(entry.get('definition') or {})
        meant = [product for product in PRODUCTS if product.tags & tags]

        if meant and all(product in absent for product in meant):
            left[meant[0].name] = left.get(meant[0].name, 0) + 1

        else:
            kept.append(entry)

    return kept, left
