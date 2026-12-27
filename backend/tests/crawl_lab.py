"""
A deterministic crawl lab: a single-page application whose routes and
API calls exist only in its JavaScript, an OpenAPI document, and an
account area that needs a session cookie (without it, every account
page redirects to the login page).

- `/` is the SPA shell: no links, one `<script src="/static/app.js">`.
- `/static/app.js` calls `fetch("/api/items?page=1")`, builds
  `/api/users/me`, and names client routes; it also mentions an
  off-site URL and a template path that must not be followed.
- `/openapi.json` lists `GET /api/search` with a `q` query parameter
  and a `POST /api/orders` that the crawler must not call.
- `/account` (cookie `session=lab`) links `/account/settings?tab=profile`.
"""

import json

from aiohttp import web

from tests.scan_lab import Lab


SHELL = '<!doctype html><html><head><title>Lab SPA</title></head><body><div id="app"></div><script src="/static/app.js"></script></body></html>'

APP_JS = """
const routes = ['/dashboard', '/reports/latest'];
async function boot() {
  const items = await fetch("/api/items?page=1").then((r) => r.json());
  const me = await fetch('/api/users/me');
  const avatar = `/api/users/${me.id}/avatar`;
  fetch("https://cdn.elsewhere.test/track.js");
  return { items, routes, avatar };
}
boot();
"""

OPENAPI = {
    'openapi': '3.0.3',
    'info': {'title': 'Lab', 'version': '1'},
    'paths': {
        '/api/search': {'get': {'parameters': [{'name': 'q', 'in': 'query'}, {'name': 'limit', 'in': 'query'}]}},
        '/api/orders': {'post': {'parameters': [{'name': 'sku', 'in': 'query'}]}},
    },
}


def html(body: str) -> web.Response:
    return web.Response(text=body, content_type='text/html')


def answer(lab: Lab, request: web.Request) -> web.Response:
    lab.requests.append(f'{request.method} {request.path_qs}')
    path = request.path

    if path == '/':
        return html(SHELL)

    if path == '/static/app.js':
        return web.Response(text=APP_JS, content_type='application/javascript')

    if path == '/openapi.json':
        return web.Response(text=json.dumps(OPENAPI), content_type='application/json')

    if path == '/robots.txt':
        return web.Response(text='User-agent: *\nDisallow: /hidden\nDisallow: /*.json$\nSitemap: /sitemap.xml\n', content_type='text/plain')

    if path == '/sitemap.xml':
        return web.Response(text='<?xml version="1.0"?><urlset><url><loc>/listed</loc></url></urlset>', content_type='application/xml')

    if path in ('/hidden', '/listed'):
        return html(f'<p>{path}</p>')

    if path.startswith('/account'):
        if request.cookies.get('session') != 'lab':
            raise web.HTTPFound('/login')

        if path == '/account':
            return html('<a href="/account/settings?tab=profile">Settings</a>')

        return html('<p>settings</p>')

    if path.startswith('/api/'):
        return web.Response(text='{"id": 1}', content_type='application/json')

    return html('<p>page</p>')
