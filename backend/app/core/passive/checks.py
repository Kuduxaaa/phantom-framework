"""
Checks over one recorded exchange. Each finds something concrete in the
messages; what is common and harmless on its own (a missing header with
no page behind it, a cookie the site only counts visits with) is left out
rather than listed.
"""

import re

from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from app.core.passive.tokens import parsed, tokens_in


Pairs = Sequence[Tuple[str, str]]


@dataclass(frozen=True)
class Kind:
    """
    A kind of observation: what it is called, how bad, and what to do.
    """

    id:       str
    title:    str
    severity: str
    cwe:      str
    text:     str
    fix:      str


@dataclass(frozen=True)
class Exchange:
    """
    One exchange as the checks read it.

    Attributes:
        url: Full address.
        request: Request headers.
        response: Response headers.
        body: Decoded response text, empty for a binary one.
        mime: Media type of the response.
    """

    url:      str
    status:   int
    request:  Pairs
    response: Pairs
    body:     str
    mime:     str

    def header(self, name: str) -> Optional[str]:
        return next((value for key, value in self.response if key.lower() == name), None)

    def headers(self, name: str) -> List[str]:
        return [value for key, value in self.response if key.lower() == name]

    @property
    def secure(self) -> bool:
        return self.url.startswith('https://')

    @property
    def page(self) -> bool:
        return self.mime == 'text/html' and self.status < 400


KINDS: Dict[str, Kind] = {kind.id: kind for kind in (
    Kind('trace', 'Error details shown to visitors', 'medium', 'CWE-209', 'The answer contains an internal error with file names, code or a database message. It tells an attacker what runs inside and where it breaks.', 'Show a plain error page and write the details to the server log.'),
    Kind('listing', 'Directory listing is on', 'medium', 'CWE-548', 'The server lists the files of a folder to anyone.', 'Turn directory listing off and check whether anything in the folder should be public.'),
    Kind('serialized', 'Serialized objects travel through the client', 'medium', 'CWE-502', 'A value the client sends back is a serialized object. If the server restores it without a signature, a forged one may run code.', 'Send plain data such as JSON, or sign the value and verify it before reading it.'),
    Kind('token-none', 'Accepts a token without a signature', 'high', 'CWE-347', 'A JSON Web Token with `alg: none` was in use. Anyone can write such a token.', 'Accept only the algorithm you sign with and reject everything else.'),
    Kind('session-cookie', 'Session cookie without protection', 'medium', 'CWE-1004', 'A cookie that looks like a session can be read by scripts or sent over plain HTTP.', 'Set HttpOnly, Secure and SameSite=Lax or Strict on the session cookie.'),
    Kind('cookie-none', 'Cross-site cookie without Secure', 'low', 'CWE-614', 'A cookie asks for SameSite=None but has no Secure flag; browsers drop it or send it in the clear.', 'Add Secure, or use SameSite=Lax.'),
    Kind('mixed', 'Secure page loads code over plain HTTP', 'medium', 'CWE-311', 'An HTTPS page pulls a script or frame over HTTP, so anyone on the network can replace it.', 'Load every resource over HTTPS.'),
    Kind('login-http', 'Password form over plain HTTP', 'high', 'CWE-319', 'A password field is served or submitted without encryption.', 'Serve and submit the form over HTTPS only.'),
    Kind('cors', 'Any site may read answers with credentials', 'high', 'CWE-942', 'The server lets an origin that any site can take read answers as the signed-in user.', 'Answer only origins on an exact list.'),
    Kind('csp', 'Content security policy allows inline code', 'low', 'CWE-1021', 'The policy is there, but `unsafe-inline` or a wildcard for scripts takes away most of its protection against script injection.', 'Use nonces or hashes for inline scripts and list exact sources.'),
    Kind('hsts', 'HTTPS is not enforced for long', 'low', 'CWE-319', 'Strict-Transport-Security lasts less than 180 days, or switches itself off.', 'Send max-age=31536000; includeSubDomains once every subdomain has HTTPS.'),
    Kind('private-ip', 'Internal address in an answer', 'info', 'CWE-200', 'The answer names a private network address. It helps to map what stands behind the site.', 'Remove internal addresses from answers and headers.'),
    Kind('source-map', 'Source code of the front end is public', 'info', 'CWE-540', 'A source map gives the original code with comments and paths.', 'Do not publish source maps, or only to your error tracker.'),
)}

TRACES = re.compile(
    r'Traceback \(most recent call last\):|\bat [\w.$<>]+\([\w$]+\.java:\d+\)|\bat [\w.<>]+ in [A-Z]:\\[^\n]{3,200}:line \d+|'
    r'<b>(?:Fatal error|Warning|Parse error)</b>:.{3,300}? on line <b>\d+</b>|\bat [^\n(]{1,100} \((?:/|[A-Z]:\\|file://)[^\n)]{3,200}:\d+:\d+\)|'
    r'You have an error in your SQL syntax|ORA-\d{5}: |SQLSTATE\[\w+\]|PG::\w+Error|psycopg2\.\w+|sqlite3\.OperationalError|System\.Data\.SqlClient\.SqlException|'
    r'Microsoft OLE DB Provider|goroutine \d+ \[running\]:',
)

LISTING = re.compile(r'<title>\s*Index of /|<h1>\s*Index of /|<title>Directory listing for /|\[To Parent Directory\]', re.I)

SERIALIZED = re.compile(r'(?<![A-Za-z0-9+/])rO0AB[A-Za-z0-9+/]{8,}|(?<![A-Za-z0-9+/])gASV[A-Za-z0-9+/]{8,}|(?<![\w])O:\d{1,3}:"[A-Za-z_\\][\w\\]*":\d+:\{|(?<![A-Za-z0-9+/])AAEAAAD/{5}')

SESSION = re.compile(r'^(__(secure|host)-)?(.*(sess(ion)?(id)?|sid|auth|jwt|access[_-]?token|refresh[_-]?token)|connect\.sid|phpsessid|jsessionid|asp\.net.*|laravel_session|remember.*|token)$', re.I)

PLAIN_CODE = re.compile(r'<(?:script|iframe)\b[^>]*\bsrc\s*=\s*["\']?(http://[^"\'\s>]+)', re.I)

PASSWORD = re.compile(r'<input\b[^>]*\btype\s*=\s*["\']?password', re.I)

PLAIN_FORM = re.compile(r'<form\b[^>]*\baction\s*=\s*["\']?(http://[^"\'\s>]+)', re.I)

PRIVATE = re.compile(r'(?<![\d.])(10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?![\d.])')

MAP = re.compile(r'//[#@]\s*sourceMappingURL=(?!data:)(\S{1,300})\s*$')


def cookie(value: str) -> Tuple[str, Dict[str, str]]:
    """
    A Set-Cookie header's name and its attributes, lowercased.
    """

    first, *rest = value.split(';')
    attributes = {}

    for item in rest:
        name, _, setting = item.strip().partition('=')
        attributes[name.lower()] = setting.strip().lower()

    return first.partition('=')[0].strip(), attributes


def around(text: str, start: int, end: int) -> str:
    return ' '.join(text[max(0, start - 20):end + 120].split())[:240]


def cookies(item: Exchange) -> Iterator[Tuple[str, str]]:
    for header in item.headers('set-cookie'):
        name, flags = cookie(header)

        if flags.get('max-age') == '0':
            continue

        missing = [label for label, key in (('HttpOnly', 'httponly'), ('Secure', 'secure')) if key not in flags and (key != 'secure' or item.secure)]

        if SESSION.match(name) and missing:
            yield 'session-cookie', f'{name} has no {" and no ".join(missing)}'

        elif flags.get('samesite') == 'none' and 'secure' not in flags:
            yield 'cookie-none', f'{name}: SameSite=None without Secure'


def policies(item: Exchange) -> Iterator[Tuple[str, str]]:
    policy = item.header('content-security-policy')

    if item.page and policy:
        rules = {parts[0].lower(): [word.lower() for word in parts[1:]] for rule in policy.split(';') if (parts := rule.split())}
        scripts = rules.get('script-src', rules.get('default-src', []))
        guarded = any(word.startswith(("'nonce-", "'sha")) for word in scripts)
        weak = [word for word in scripts if word in ('*', 'http:', 'https:', 'data:') or (word == "'unsafe-inline'" and not guarded)]

        if weak and "'strict-dynamic'" not in scripts:
            yield 'csp', f'script sources include {", ".join(weak)}'

    transport = item.header('strict-transport-security')
    age = re.search(r'max-age\s*=\s*"?(\d+)', transport or '', re.I)

    if item.secure and age and int(age[1]) < 15_552_000:
        yield 'hsts', f'max-age={age[1]}'

    allow_origin = item.header('access-control-allow-origin') or ''
    credentials = (item.header('access-control-allow-credentials') or '').lower() == 'true'

    if credentials and allow_origin == 'null':
        yield 'cors', 'The origin "null" may read answers with credentials; any page can have it from a sandboxed frame'

    elif credentials and allow_origin:
        origin = next((value for name, value in item.request if name.lower() == 'origin'), None)

        if origin and allow_origin == origin and (urlsplit(origin).hostname or '').lower() != (urlsplit(item.url).hostname or '').lower():
            yield 'cors', f'The origin {origin} is reflected back and may read answers with credentials; another site set it and can read them as the signed-in user'


def content(item: Exchange) -> Iterator[Tuple[str, str]]:
    script = 'javascript' in item.mime

    if not script:
        for kind, pattern in (('trace', TRACES), ('listing', LISTING)):
            found = pattern.search(item.body)

            if found:
                yield kind, around(item.body, found.start(), found.end())

        found = PRIVATE.search(item.body) or next((hit for _name, value in item.response if (hit := PRIVATE.search(value))), None)

        if found and found[1] != item.url.split('/')[2].split(':')[0]:
            yield 'private-ip', found[1]

    elif (found := MAP.search(item.body[-400:].rstrip())):
        yield 'source-map', found[1]

    if item.page:
        found = PLAIN_CODE.search(item.body) if item.secure else None

        if found:
            yield 'mixed', found[1][:240]

        if PASSWORD.search(item.body):
            target = PLAIN_FORM.search(item.body)

            if not item.secure and not local(item.url):
                yield 'login-http', item.url[:240]

            elif target and item.secure:
                yield 'login-http', f'submits to {target[1][:200]}'


def local(url: str) -> bool:
    host = url.split('/')[2].rsplit(':', 1)[0].strip('[]').lower()

    return host in ('localhost', '127.0.0.1', '::1') or host.endswith('.localhost') or bool(PRIVATE.fullmatch(host))


def carried(item: Exchange) -> Iterator[Tuple[str, str]]:
    """
    What the client sends: serialized objects and unsigned tokens.
    """

    sent = '\n'.join([item.url, *(value for name, value in item.request if name.lower() in ('cookie', 'authorization') or name.lower().startswith('x-'))])
    found = SERIALIZED.search(sent)

    if found:
        yield 'serialized', f'{found[0][:24]}…'

    if item.status < 400 and any(str(parsed(token)[0].get('alg', '')).lower() == 'none' for token in tokens_in(sent)):
        yield 'token-none', f'Answered {item.status} to a token with alg "none"'


CHECKS: Tuple[Callable[[Exchange], Iterator[Tuple[str, str]]], ...] = (cookies, policies, content, carried)


def observe(item: Exchange) -> List[Tuple[str, str]]:
    """
    What one exchange shows, as `(kind, evidence)`.
    """

    return [seen for check in CHECKS for seen in check(item)]
