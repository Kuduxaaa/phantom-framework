"""
Paths a script calls through a base address.
"""

import pytest

from app.core.scanners.discovery import script_paths


ORIGIN = 'https://shop.test'


@pytest.mark.parametrize('script', [
    "const api = p => fetch('/api' + p); api('/tasks?project=' + id)",
    "const api = p => fetch(`/api${p}`); api('/tasks?project=' + id)",
    "axios.create({baseURL: '/api/'}).get('/tasks?project=' + id)",
    "const API_URL = 'https://shop.test/api'; get(API_URL + '/tasks?project=')",
    "x.open(method, '/api' + path); call('/tasks?project=')",
])
def test_calls_are_read_under_the_base_they_are_joined_to(script: str) -> None:
    """
    A path is given as written and under the base, query names included.
    """

    paths = script_paths(script, ORIGIN)

    assert '/api/tasks?project=' in paths and '/tasks?project=' in paths


@pytest.mark.parametrize('script', [
    "fetch('/users/' + id); go('/about')",
    "const baseURL = 'https://other.test/api'; go('/about')",
])
def test_an_object_path_or_another_host_is_no_base(script: str) -> None:
    """
    `/users/` + id is a call of its own, and another host is not crawled.
    """

    assert not [path for path in script_paths(script, ORIGIN) if path.endswith('/about') and path != '/about']


def test_a_path_already_under_the_base_is_not_doubled() -> None:
    """
    `/api/me` stays itself.
    """

    assert '/api/api/me' not in script_paths("fetch('/api' + p); fetch('/api/me')", ORIGIN)


def test_robots_rules_and_sitemaps_are_read() -> None:
    """
    Allow and Disallow paths are kept, wildcards are cut back to nothing to
    crawl, comments and blank lines are ignored, and Sitemap lines are
    collected apart from the paths.
    """

    from app.core.scanners.discovery import robots_targets

    body = (
        '# a comment\n'
        'User-agent: *\n'
        'Disallow: /admin\n'
        'Allow: /public/page\n'
        'Disallow: /search?*\n'
        'Disallow: /*.json$\n'
        'Disallow: /\n'
        '\n'
        'Sitemap: https://shop.test/sitemap.xml\n'
    )

    paths, sitemaps = robots_targets(body)

    assert paths == ['/admin', '/public/page', '/search?']
    assert sitemaps == ['https://shop.test/sitemap.xml']


def test_sitemap_locs_read_only_a_real_sitemap() -> None:
    """
    A urlset's and a sitemap index's `<loc>` entries are read; a body that
    is not a sitemap (an app shell served for an unknown path) yields none.
    """

    from app.core.scanners.discovery import sitemap_locs

    urlset = '<?xml version="1.0"?><urlset><url><loc>https://shop.test/a</loc></url><url><loc> /b </loc></url></urlset>'
    index = '<sitemapindex><sitemap><loc>https://shop.test/sitemap-1.xml</loc></sitemap></sitemapindex>'

    assert sitemap_locs(urlset) == ['https://shop.test/a', '/b']
    assert sitemap_locs(index) == ['https://shop.test/sitemap-1.xml']
    assert sitemap_locs('<!doctype html><html><body><loc>not-a-sitemap</loc></body></html>') == []
    assert sitemap_locs('') == []
