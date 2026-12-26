"""
A deterministic scan lab for detection benchmarks: one local server in
two modes.

- `vulnerable` answers like a careless application: `/search?q=` and
  the other reflection points echo input unencoded, `/product?id=` with
  a quote returns a MySQL error, a `POST /api/search` with a quote in its
  JSON body returns the same error (an injectable JSON API), `?url=` pointing at the cloud metadata
  address returns the metadata listing (server-side request forgery),
  `/api/user` returns JSON with a token,
  `/.git/config` and `/.env` serve their real contents, `/files/` lists
  its directory, credential and config files (`/.aws/credentials`,
  `/.npmrc`, `/.htpasswd`, `/web.config`) are served in the clear, a
  request with an `Origin` header is answered with that origin reflected
  and credentials allowed,
  and every response carries version headers.
- `hardened` serves the same routes the careful way: input HTML-escaped,
  no database errors, no secrets, no version headers.

Every request is counted, so benchmarks can bound resource use.
"""

import asyncio
import html
import threading

from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List

from aiohttp import web


REFLECTION_PARAMS = ('q', 'name', 'id', 'title', 'text', 'cat', 'url', 'redirect', 'next', 'file', 'page')

MYSQL_ERROR = "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1"

BODY_TEXT = web.RequestKey('body_text', str)


@dataclass
class Lab:
    mode: str
    port: int = 0
    requests: List[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f'http://127.0.0.1:{self.port}'


def answer(lab: Lab, request: web.Request) -> web.Response:
    lab.requests.append(f'{request.method} {request.path_qs}')
    vulnerable = lab.mode == 'vulnerable'
    headers = {'X-Powered-By': 'PHP/5.4.1', 'Server': 'Apache/2.2.15'} if vulnerable else {}

    origin = request.headers.get('Origin')

    if vulnerable and origin:
        headers = {**headers, 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true'}

    if vulnerable and request.path == '/.git/config':
        return web.Response(text='[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = git@example.com:app.git\n', headers=headers)

    if vulnerable and request.path == '/.env':
        return web.Response(text='APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:QmFzZTY0U2VjcmV0S2V5\nDB_CONNECTION=mysql\nDB_PASSWORD=s3cr3t-pass\n', headers=headers)

    if vulnerable and request.path.rstrip('/') == '/files':
        listing = '<html><head><title>Index of /files</title></head><body><h1>Index of /files</h1><pre><a href="../">Parent Directory</a>\n<a href="backup.zip">backup.zip</a>\n<a href="notes.txt">notes.txt</a>\n</pre></body></html>'
        return web.Response(text=listing, content_type='text/html', headers=headers)

    if vulnerable and request.path in ('/phpinfo.php', '/info.php'):
        info = '<html><head><title>phpinfo()</title></head><body><h1 class="p">PHP Version 5.4.1</h1><table><tr><td>System</td><td>Linux lab 5.4.0</td></tr><tr><td>Loaded Configuration File</td><td>/etc/php/php.ini</td></tr></table></body></html>'
        return web.Response(text=info, content_type='text/html', headers=headers)

    if vulnerable and request.path in ('/openapi.json', '/swagger.json', '/v2/api-docs'):
        spec = '{"openapi": "3.0.1", "info": {"title": "Lab API", "version": "1.0"}, "paths": {"/api/user": {"get": {"summary": "User"}}}}'
        return web.Response(text=spec, content_type='application/json', headers=headers)

    if vulnerable and request.path.rstrip('/') == '/actuator':
        links = '{"_links": {"self": {"href": "http://lab/actuator"}, "health": {"href": "http://lab/actuator/health"}, "env": {"href": "http://lab/actuator/env"}, "beans": {"href": "http://lab/actuator/beans"}}}'
        return web.Response(text=links, content_type='application/json', headers=headers)

    if vulnerable and request.path in ('/id_rsa', '/.ssh/id_rsa'):
        key = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt\nAAAAC2V4YW1wbGUtbGFiAAAAAA==\n-----END OPENSSH PRIVATE KEY-----\n'
        return web.Response(text=key, content_type='text/plain', headers=headers)

    if vulnerable and request.path in ('/backup.sql', '/dump.sql', '/database.sql'):
        dump = '-- MySQL dump 10.13\nDROP TABLE IF EXISTS `users`;\nCREATE TABLE `users` (`id` int, `name` varchar(64), `pass` varchar(64)) ENGINE=InnoDB;\nINSERT INTO `users` VALUES (1,\'admin\',\'5f4dcc3b5aa765d61d8327deb882cf99\');\n'
        return web.Response(text=dump, content_type='text/plain', headers=headers)

    if vulnerable and request.path == '/server-status':
        status = '<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for lab</h1><dl><dt>Server Version: Apache/2.2.15</dt><dt>Total accesses: 4211</dt></dl></body></html>'
        return web.Response(text=status, content_type='text/html', headers=headers)

    if vulnerable and request.path in ('/.aws/credentials', '/aws/credentials'):
        creds = '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n'
        return web.Response(text=creds, content_type='text/plain', headers=headers)

    if vulnerable and request.path in ('/.npmrc', '/npmrc'):
        rc = '//registry.npmjs.org/:_authToken=npm_0123456789abcdefghijklmnopqrstuvwx\nalways-auth=true\n'
        return web.Response(text=rc, content_type='text/plain', headers=headers)

    if vulnerable and request.path in ('/.htpasswd', '/htpasswd'):
        passwd = 'admin:$apr1$Zx9mK3qQ$aBcDeFgHiJkLmNoPqRsTuv\nops:$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ012\n'
        return web.Response(text=passwd, content_type='text/plain', headers=headers)

    if vulnerable and request.path in ('/web.config', '/web.config.bak'):
        cfg = '<?xml version="1.0" encoding="UTF-8"?>\n<configuration>\n  <connectionStrings>\n    <add name="Default" connectionString="Server=db;Database=app;User Id=sa;Password=s3cr3t;" />\n  </connectionStrings>\n  <system.web>\n    <compilation debug="true" />\n  </system.web>\n</configuration>\n'
        return web.Response(text=cfg, content_type='application/xml', headers=headers)

    if request.path == '/api/user':
        body: Dict[str, Any] = {'user': {'id': 7, 'name': 'lab'}}

        if vulnerable:
            body['user']['token'] = 'lab-session-token-0123456789'

        return web.json_response(body, headers=headers)

    if request.path == '/product' and "'" in request.query.get('id', '') and vulnerable:
        return web.Response(status=500, text=f'<html><body><b>Warning</b>: {MYSQL_ERROR}</body></html>', content_type='text/html', headers=headers)

    if request.path == '/api/search' and request.method in ('POST', 'PUT', 'PATCH'):
        if vulnerable and "'" in request.get(BODY_TEXT, ''):
            return web.Response(status=500, text=f'<html><body><b>Warning</b>: {MYSQL_ERROR}</body></html>', content_type='text/html', headers=headers)

        return web.json_response({'results': []}, headers=headers)

    fetched = request.query.get('url', '')

    if vulnerable and fetched.startswith('http://169.254.169.254/latest/meta-data'):
        return web.Response(text='ami-id\nami-launch-index\nhostname\ninstance-id\nlocal-hostname\n', headers=headers)

    reflected = [request.query[name] for name in REFLECTION_PARAMS if name in request.query and request.path != '/product']
    shown = ' '.join(value if vulnerable else html.escape(value) for value in reflected)

    return web.Response(text=f'<html><head><title>Lab</title></head><body><p>Results for {shown}</p></body></html>', content_type='text/html', headers=headers)


@contextmanager
def serving(lab: Lab, handler: Callable[[Lab, web.Request], web.Response]) -> Iterator[Lab]:
    """
    Serve `handler` for `lab` on 127.0.0.1 in its own thread and loop.
    """

    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state: Dict[str, Any] = {}

    async def route(request: web.Request) -> web.Response:
        if request.body_exists:
            request[BODY_TEXT] = await request.text()

        response = handler(lab, request)

        return await response if asyncio.iscoroutine(response) else response

    async def start() -> None:
        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', route)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, '127.0.0.1', 0)
        await site.start()
        state['runner'] = runner
        lab.port = site._server.sockets[0].getsockname()[1]

    def run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    ready.wait(10)

    try:
        yield lab
    finally:
        asyncio.run_coroutine_threadsafe(state['runner'].cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)


@contextmanager
def scan_lab(mode: str) -> Iterator[Lab]:
    """
    Run the lab on 127.0.0.1 in its own thread and loop.
    """

    with serving(Lab(mode=mode), answer) as lab:
        yield lab
