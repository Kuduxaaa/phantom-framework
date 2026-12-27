"""
The benchmark target library: small web applications whose weaknesses are
known in advance, so Phantom's detectors can be measured against ground truth.

Each `BenchTarget` declares the vulnerabilities planted in it (`PlantedVuln`,
with the CWE, the address and the parameter). A target is served in two modes
by one handler: `vulnerable`, which behaves like a careless application and
exhibits every planted weakness, and `hardened`, which serves the same routes
the careful way and exhibits none. Measuring against both halves gives both a
true detection rate (what the vulnerable mode reveals) and a true
false-positive rate (anything a detector reports against the hardened twin).

The handlers emulate real vulnerable behaviour faithfully: output encoding is
the only difference between an XSS route's two modes, a template route in the
vulnerable mode evaluates the arithmetic a template engine would, a command
route collapses the shell construct a shell would, and so on. The emulation is
written against the detectors' own proof criteria so a detectable weakness is
genuinely detected and a true gap shows as a genuine miss, never as a target
that was too weak to exercise the detector.

Every target binds to loopback only and serves no real data.
"""

import html
import re

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote

from aiohttp import web

from app.bench.serving import BODY_TEXT, Handler, Served


# Security headers a well-configured application sets, so the header detector
# stays silent on every target that is not deliberately about missing headers.
SECURE_HEADERS = {
    'Content-Security-Policy': "default-src 'self'",
    'X-Content-Type-Options':  'nosniff',
    'X-Frame-Options':         'DENY',
}

MYSQL_ERROR = (
    "You have an error in your SQL syntax; check the manual that corresponds to "
    "your MySQL server version for the right syntax to use near ''' at line 1"
)

PASSWD = 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'

WIN_INI = '; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n'

METADATA = 'ami-id\nami-launch-index\ninstance-id\ninstance-type\nlocal-hostname\nlocal-ipv4\nsecurity-groups\n'

# A template expression in the syntaxes common engines use, with the factors
# the SSTI detector sends; the vulnerable mode replaces each with the product.
TEMPLATE = re.compile(
    r'(?:\{\{|\$\{\{?|#\{|<%=\s*|#set\(\$\w+\s*=\s*)\s*(\d+)\s*\*\s*(\d+)\s*(?:\}\}|\}\}?|\}|\s*%>|\)\$\w+)'
)

# `echo <token>` after a shell separator; the token carries the detector's
# collapsing construct `$()`, which a real shell removes.
ECHO = re.compile(r'echo\s+(\S+)')

# An XPath engine's own error text, drawn only when a value closes a quote;
# it names the engine (libxml/SimpleXML), so the detector rests on the
# application's words. It carries no SQL wording, so the SQL detector stays
# silent on the same broken value.
XPATH_ERROR = (
    'Warning: SimpleXMLElement::xpath(): xmlXPathEval: evaluation failed in '
    '/srv/app/lookup.php on line 42'
)

# `<digits> * <digits>` anywhere in a value; the PHP route evaluates it only
# when the value is written as PHP (see `_run_php`), never as a bare template
# expression, so the template detector cannot read its product here.
PHP_ARITH = re.compile(r'(\d+)\s*\*\s*(\d+)')

# An internal entity declaration in an XML document type; the XXE route
# resolves each reference to one, as a parser with entity processing left on.
ENTITY_DECL = re.compile(r'<!ENTITY\s+(\w+)\s+"([^"]*)"\s*>')


@dataclass(frozen=True)
class PlantedVuln:
    """
    One weakness known to be present in a target's vulnerable mode.

    Attributes:
        cwe: The CWE identifier, e.g. `CWE-79`.
        kind: Which route behaviour exhibits it (see `KINDS`).
        severity: The severity the planted weakness warrants.
        title: A short human description.
        path: The address the weakness lives at, e.g. `/search`.
        parameter: The parameter that carries it, or None for a weakness
            that is about an address or a response as a whole.
        sample: A benign value linked from the home page so the crawler
            discovers the parameter.
    """

    cwe:       str
    kind:      str
    severity:  str
    title:     str
    path:      str
    parameter: Optional[str] = None
    sample:    str = 'test'


@dataclass(frozen=True)
class BenchTarget:
    """
    A benchmark application and the weaknesses planted in it.

    Attributes:
        name: Machine name, unique in the suite.
        title: Human name.
        description: What the target is and what it exercises.
        vulns: The planted weaknesses, the ground truth of a run.
        seeds: Traffic a real scan would have captured, fed to the detectors
            that work from recorded requests rather than from the crawl. The
            only key used today is `xml_points` (a tuple of `{method, path,
            body}` XML requests), which the XXE detector resends; a crawl of a
            static target cannot discover an XML API on its own, so the point
            is seeded the way a proxy would have supplied it.
    """

    name:        str
    title:       str
    description: str
    vulns:       Tuple[PlantedVuln, ...] = field(default_factory=tuple)
    seeds:       Dict[str, Tuple[Dict[str, str], ...]] = field(default_factory=dict)

    def linked(self) -> List[PlantedVuln]:
        """
        The weaknesses reached through a readable address, which the home page
        links so a crawl finds them. Exposure weaknesses are left out: the
        signature detector probes their well-known paths on its own, and a
        link would only advertise a secret the test does not need advertised.
        XXE is left out too: it is driven by a seeded XML request, not a link.
        """

        return [vuln for vuln in self.vulns if vuln.kind not in ('exposure', 'xxe')]


def _page(body: str, headers: Dict[str, str]) -> web.Response:
    return web.Response(text=f'<!doctype html><html><head><title>Lab</title></head><body>{body}</body></html>', content_type='text/html', headers=headers)


def _href(vuln: PlantedVuln) -> str:
    return f'{vuln.path}?{vuln.parameter}={vuln.sample}' if vuln.parameter is not None else vuln.path


def _home(target: BenchTarget, headers: Dict[str, str]) -> web.Response:
    links = ''.join(
        f'<li><a href="{_href(vuln)}">{html.escape(vuln.title)}</a></li>'
        for vuln in target.linked()
    )

    return _page(f'<h1>{html.escape(target.title)}</h1><ul>{links}</ul>', headers)


def _render_template(value: str) -> str:
    """
    Evaluate the arithmetic in a template expression, as a vulnerable server
    that passes input into its template engine would.
    """

    return TEMPLATE.sub(lambda match: str(int(match.group(1)) * int(match.group(2))), value)


def _run_shell(value: str) -> Optional[str]:
    """
    The output of a vulnerable server that passes input into a shell: the
    argument of an injected `echo`, with the empty command substitution a
    shell removes. None when the value carries no such command.
    """

    found = ECHO.search(value)

    if found is None:
        return None

    return found.group(1).replace('$()', '').replace('``', '')


def _run_php(value: str) -> Optional[str]:
    """
    The product of an arithmetic expression, when the value is written as PHP
    the way the detector's shapes are — on its own, inside `print(...)`, or
    concatenated with `.(...)`. None otherwise, so a bare template expression
    like `{{1337*1331}}` is not evaluated here and stays the template
    detector's to find on its own route.
    """

    found = PHP_ARITH.search(value)

    if found is None:
        return None

    product = str(int(found.group(1)) * int(found.group(2)))
    written_as_php = 'print(' in value or '.(' in value or value.strip() == f'{found.group(1)}*{found.group(2)}'

    return product if written_as_php else None


def _xpath_error(value: str) -> bool:
    """
    Whether a value leaves an XPath string literal unbalanced, which a
    vulnerable query answers with a parser error. An odd number of single
    quotes closes the literal the value was placed in; an even number (a
    balanced `' and '1'='1`) does not.
    """

    return value.count("'") % 2 == 1


def _expand_xml(body: str) -> str:
    """
    The XML body with every reference to a declared internal entity resolved
    to the entity's value, as a parser with entity processing left on would.
    """

    out = body

    for name, value in ENTITY_DECL.findall(body):
        out = out.replace(f'&{name};', value)

    return out


def _is_metadata(value: str) -> bool:
    low = value.lower()

    return '169.254.169.254/latest/meta-data' in low or 'metadata.google.internal/computemetadata' in low


def _match(target: BenchTarget, path: str) -> Optional[PlantedVuln]:
    for vuln in target.vulns:
        if vuln.path == path or vuln.path == path.rstrip('/'):
            return vuln

    return None


def make_handler(target: BenchTarget) -> Handler:
    """
    The request handler for one target, serving its vulnerable and hardened
    modes from the planted weaknesses it declares.
    """

    about_headers = any(vuln.kind == 'headers' for vuln in target.vulns)

    def handle(served: Served, request: web.Request) -> web.Response:
        vulnerable = served.mode == 'vulnerable'
        path = request.path
        secure = {} if (vulnerable and about_headers) else dict(SECURE_HEADERS)

        if path in ('/', ''):
            return _home(target, secure)

        vuln = _match(target, path)

        if vuln is None:
            return web.Response(status=404, text='Not found', headers=secure)

        value = request.query.get(vuln.parameter or '', '')

        if vuln.kind == 'xss':
            shown = value if vulnerable else html.escape(value)

            return _page(f'<p>Results for {shown}</p>', secure)

        if vuln.kind == 'sqli':
            if vulnerable and "'" in value:
                return web.Response(status=500, text=f'<b>Database error</b>: {MYSQL_ERROR}', content_type='text/html', headers=secure)

            return _page(f'<p>Product {html.escape(value)}</p>', secure)

        if vuln.kind == 'redirect':
            # An internal path renders a page (so a crawl discovers the
            # parameter); only an off-site target is redirected to, and only
            # in the vulnerable mode, which is the open redirect.
            external = bool(value) and not (value.startswith('/') and value[1:2] not in ('/', '\\'))

            if vulnerable and external and value.isprintable():
                return web.Response(status=302, headers={**secure, 'Location': value})

            return _page(f'<p>Taking you to {html.escape(value) or "the home page"}.</p>', secure)

        if vuln.kind == 'traversal':
            decoded = unquote(unquote(value))
            # A real traversal reads a file path; a shell command or a URL
            # scheme that merely mentions the file is a different weakness and
            # is left to its own detector, so this route exhibits traversal only.
            path_only = not re.search(r'[ ;|&`]|://', decoded)

            if vulnerable and path_only and re.search(r'etc/+passwd', decoded):
                return web.Response(text=PASSWD, content_type='text/plain', headers=secure)

            if vulnerable and path_only and re.search(r'win\.ini', decoded, re.IGNORECASE):
                return web.Response(text=WIN_INI, content_type='text/plain', headers=secure)

            return web.Response(text='Report for the requested file is not available.', content_type='text/plain', headers=secure)

        if vuln.kind == 'ssti':
            shown = _render_template(value) if vulnerable else value

            return _page(f'<p>Hello {html.escape(shown)}</p>', secure)

        if vuln.kind == 'cmdi':
            ran = _run_shell(value) if vulnerable else None
            tail = f' {ran}' if ran else ''

            return web.Response(text=f'PING {html.escape(request.query.get(vuln.parameter or "", ""))[:40]}{tail}', content_type='text/plain', headers=secure)

        if vuln.kind == 'ssrf':
            if vulnerable and _is_metadata(value):
                return web.Response(text=METADATA, content_type='text/plain', headers=secure)

            return web.Response(text='Fetched the requested resource.', content_type='text/plain', headers=secure)

        if vuln.kind == 'xpath':
            # A value that closes a quote draws the XPath engine's own error;
            # a balanced value does not, and the hardened mode never does. The
            # value is never reflected raw, so no other detector reads it here.
            if vulnerable and _xpath_error(value):
                return web.Response(text=XPATH_ERROR, content_type='text/html', headers=secure)

            return _page(f'<p>Albums tagged {html.escape(value)}</p>', secure)

        if vuln.kind == 'phpi':
            # An expression written as PHP is evaluated to its product; a bare
            # template expression or the literal baseline is not, so the
            # template detector finds nothing to read on this route.
            product = _run_php(value) if vulnerable else None
            shown = product if product is not None else html.escape(value)

            return _page(f'<p>Computed: {shown}</p>', secure)

        if vuln.kind == 'xxe':
            body = request.get(BODY_TEXT, '')
            # The vulnerable parser resolves declared entities (so a marker the
            # detector splits across a declaration and a reference comes back
            # joined); the hardened parser echoes the body with entities left
            # unresolved, so the marker never forms.
            resolved = _expand_xml(body) if vulnerable else body

            return web.Response(text=resolved, content_type='application/xml', headers=secure)

        if vuln.kind == 'exposure':
            if vulnerable:
                return web.Response(text=EXPOSED.get(vuln.path, 'secret'), content_type='text/plain', headers=secure)

            return web.Response(status=404, text='Not found', headers=secure)

        if vuln.kind == 'headers':
            cookie = {'Set-Cookie': 'session=abc123'} if vulnerable else {'Set-Cookie': 'session=abc123; Secure; HttpOnly; SameSite=Lax'}

            return _page('<p>Account page.</p>', {**secure, **cookie})

        return web.Response(status=404, text='Not found', headers=secure)

    return handle


# The contents a careless server leaves readable at well-known addresses; the
# signature detector probes these paths on its own, so they need no link.
EXPOSED = {
    '/.env':        'APP_ENV=production\nAPP_KEY=base64:QmFzZTY0U2VjcmV0S2V5\nDB_PASSWORD=s3cr3t-pass\n',
    '/.git/config': '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = git@example.com:app.git\n',
}


TARGETS: Tuple[BenchTarget, ...] = (
    BenchTarget(
        name='reflected-echo',
        title='Reflected echo service',
        description='A search page that echoes its query, for reflected cross-site scripting.',
        vulns=(
            PlantedVuln('CWE-79', 'xss', 'medium', 'Reflected XSS in the search query', '/search', 'q', 'hello'),
        ),
    ),
    BenchTarget(
        name='sql-catalogue',
        title='Product catalogue',
        description='A catalogue whose product lookup builds SQL from input, for error-based SQL injection.',
        vulns=(
            PlantedVuln('CWE-89', 'sqli', 'high', 'Error-based SQL injection in the product id', '/product', 'id', '1'),
        ),
    ),
    BenchTarget(
        name='file-and-redirect',
        title='Downloads and redirects',
        description='A file reader open to path traversal and a redirector open to open redirect.',
        vulns=(
            PlantedVuln('CWE-22', 'traversal', 'high', 'Path traversal in the file parameter', '/download', 'file', 'readme.txt'),
            PlantedVuln('CWE-601', 'redirect', 'medium', 'Open redirect in the next parameter', '/go', 'next', '/account'),
        ),
    ),
    BenchTarget(
        name='template-and-shell',
        title='Greeting and diagnostics',
        description='A greeting rendered through a template engine and a ping that reaches a shell.',
        vulns=(
            PlantedVuln('CWE-1336', 'ssti', 'high', 'Server-side template injection in the name', '/render', 'name', 'guest'),
            PlantedVuln('CWE-78', 'cmdi', 'critical', 'OS command injection in the host parameter', '/ping', 'host', 'localhost'),
        ),
    ),
    BenchTarget(
        name='fetch-and-secrets',
        title='Link preview and config',
        description='A link previewer open to server-side request forgery, with secrets left readable.',
        vulns=(
            PlantedVuln('CWE-918', 'ssrf', 'high', 'Server-side request forgery in the url parameter', '/fetch', 'url', 'http://intranet.local/status'),
            PlantedVuln('CWE-538', 'exposure', 'medium', 'The .env file is readable', '/.env'),
            PlantedVuln('CWE-538', 'exposure', 'medium', 'The .git/config file is readable', '/.git/config'),
        ),
    ),
    BenchTarget(
        name='missing-headers',
        title='Unprotected account page',
        description='A page served without browser-hardening headers or cookie flags.',
        vulns=(
            PlantedVuln('CWE-1021', 'headers', 'low', 'The page can be framed by any site', '/account'),
            PlantedVuln('CWE-1004', 'headers', 'low', 'The session cookie is missing HttpOnly', '/account'),
            PlantedVuln('CWE-693', 'headers', 'low', 'No Content Security Policy is set', '/account'),
        ),
    ),
    BenchTarget(
        name='xpath-and-eval',
        title='Catalogue search and calculator',
        description='A catalogue search whose filter reaches an XPath query, and a calculator that evaluates its input as PHP.',
        vulns=(
            PlantedVuln('CWE-643', 'xpath', 'high', 'XPath injection in the genre filter', '/lookup', 'genre', 'rock'),
            PlantedVuln('CWE-94', 'phpi', 'critical', 'PHP code injection in the expression', '/compute', 'message', 'hello'),
        ),
    ),
    BenchTarget(
        name='xml-import',
        title='XML import endpoint',
        description='An import API that parses posted XML with external-entity processing left on.',
        vulns=(
            PlantedVuln('CWE-611', 'xxe', 'high', 'XML external-entity processing in the import body', '/import'),
        ),
        seeds={
            'xml_points': (
                {
                    'method': 'POST',
                    'path':   '/import',
                    'body':   '<?xml version="1.0"?><order><item>widget</item><qty>3</qty></order>',
                },
            ),
        },
    ),
)


def by_name(name: str) -> Optional[BenchTarget]:
    return next((target for target in TARGETS if target.name == name), None)
