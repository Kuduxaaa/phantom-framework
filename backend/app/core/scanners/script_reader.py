"""
What a script names (`docs/guides/scans.md`, "What the crawler reads"):
the other scripts it loads, the addresses it calls with their method and
fields, client routes, files and APIs on other hosts.

Built bundles are read as text, never run. They keep addresses in a few
shapes, and each is put back together:

- `"/api/users/" + id + "/orders"`, `"/api/users/".concat(id)` and
  `` `/api/users/${id}` `` are one address with a variable in it;
- `import("./Users-B1f.js")`, a list of `"assets/Users-B1f.js"` and
  webpack's table of chunk names and hashes are scripts to read next;
- `.post("/login", {email, password})` and `{method: "POST"}` say that an
  address changes data, so it is written down and never requested.
"""

import json
import re

from dataclasses import dataclass, field
from typing import Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import urljoin, urlsplit


VARIABLE = '\x00'
"""
Stands for a value the script puts into an address while it runs.
"""

HOLE = r'\$\{[^{}`]{1,160}\}'

CHARS = rf'(?:[A-Za-z0-9_\-./~%@+:]|{HOLE}|\{{[A-Za-z_]\w*\}})'

QUERY = rf'(?:\?(?:[A-Za-z0-9_\-.~%=&+:,\[\]]|{HOLE})*)?'

ROOTED = re.compile(rf'''(["'`])((?:(?:https?|wss?)://[A-Za-z0-9.\-]+(?::\d+)?|{HOLE})?/{CHARS}*{QUERY})(?:\#[^"'`\s]*)?\1''')

RELATIVE = re.compile(rf'''(?:\bfetch|\baxios(?:\.\w+)?|(?:\$|jQuery)\.(?:get|post|ajax|getJSON)|\.open\(\s*["']\w+["']\s*,|\bnew\s+(?:Request|EventSource|WebSocket))\(?\s*(["'`])([A-Za-z0-9_]{CHARS}*{QUERY})\1''')

SCRIPT = re.compile(r'''(["'`])((?:https?://[A-Za-z0-9.\-]+(?::\d+)?)?[A-Za-z0-9_\-./~@%+\[\]()]{1,300}\.m?js)(?:\?[A-Za-z0-9_\-.=&]*)?\1''')

IMPORTED = re.compile(r'(?:\bimport\s*\(\s*|\bimport\s*|\bfrom\s*|\bimportScripts\(\s*|\bnew\s+(?:Shared)?Worker\(\s*(?:new\s+URL\(\s*)?)$')

JOINED = re.compile(r'''\s*\+\s*(?:encodeURIComponent|encodeURI|String)?\(?[A-Za-z_$][\w$.]*(?:\([\w$.,]*\)|\[[\w$."']+\])*\)?''')

MORE = re.compile(rf'''\s*\+\s*(["'`])({CHARS}*{QUERY})\1''')

CONCAT = re.compile(r'\s*\.concat\(')

METHOD_CALL = re.compile(r'(?:\.|\b)(get|post|put|patch|delete|del|head|options)\s*(?:<[^<>()]{1,60}>)?\(\s*$', re.I)

OPEN_CALL = re.compile(r'''\.open\(\s*["'](\w{3,7})["']\s*,\s*$''')

CALLED = re.compile(r'(?:\bfetch|\baxios|\brequest|\bajax|\bRequest|\bEventSource|\bWebSocket|\bhttp)\s*\(\s*$|\b(?:url|endpoint|uri)["\']?\s*:\s*$', re.I)

NAMED_METHOD = re.compile(r'''\b(?:method|type)["']?\s*:\s*["'`](get|post|put|patch|delete|head)["'`]''', re.I)

METHODS = {'get': 'GET', 'post': 'POST', 'put': 'PUT', 'patch': 'PATCH', 'delete': 'DELETE', 'del': 'DELETE', 'head': 'GET', 'options': None}

MAP = re.compile(r'(?://|/\*)[#@]\s*sourceMappingURL=([^\s*\'"]{1,500})')

CHUNK_TABLE = re.compile(r'\.u\s*=\s*(?:function\s*\(\w+\)\s*\{\s*return\s*|\(?\w+\)?\s*=>\s*)|\.p\s*\+\s*(?=["\'(])')

PUBLIC = re.compile(r'''\b[\w$]{1,3}\.p\s*=\s*["']([^"']{0,200})["']''')

ENTRY = re.compile(r'''(?:["']([^"']{1,120})["']|([\w$.]{1,60}))\s*:\s*["']([^"']{0,200})["']''')

MEDIA = ('.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico', '.webp', '.avif', '.bmp', '.css', '.woff', '.woff2', '.ttf', '.eot', '.otf', '.map', '.mp4', '.webm', '.mp3', '.wav', '.ogg')

FILES = ('.pdf', '.zip', '.tar', '.gz', '.tgz', '.rar', '.7z', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.csv', '.sql', '.bak', '.db', '.sqlite', '.apk', '.exe', '.dmg', '.msi')

AN_API = re.compile(r'(?:^|[/.])(?:api|graphql|rest|rpc|v\d+)(?:[/.]|$)', re.I)

MAX_ADDRESSES = 600

MAX_PLACES = 6000

MAX_CHUNKS = 400

MAX_FIELDS = 40

WINDOW = 800


class Call(NamedTuple):
    """
    An address a script uses. `method` is None when nothing says how, and
    `address` holds VARIABLE where a value goes.
    """

    method:  Optional[str]
    address: str
    query:   Tuple[str, ...] = ()
    fields:  Tuple[str, ...] = ()


@dataclass
class Named:
    """
    Everything one script names: scripts and files as absolute addresses,
    calls as paths of its own site, `elsewhere` on other hosts.
    """

    scripts:   List[str] = field(default_factory=list)
    calls:     List[Call] = field(default_factory=list)
    files:     List[str] = field(default_factory=list)
    elsewhere: List[Call] = field(default_factory=list)
    map:       Optional[str] = None


def shown(address: str) -> str:
    """
    An address for people: `{value}` where the script puts one.
    """

    return address.replace(VARIABLE, '{value}')


def filled(address: str) -> str:
    """
    An address that can be requested: 1 where the script puts a value.
    """

    return address.replace(VARIABLE, '1')


def marked(value: str) -> str:
    """
    Variables of a template or a route (`${id}`, `{id}`, `:id`) as one sign.
    """

    value = re.sub(HOLE, VARIABLE, value)
    value = re.sub(r'\{[A-Za-z_]\w*\}', VARIABLE, value)

    return re.sub(r'(?<=/):[A-Za-z_]\w*', VARIABLE, value)


def closing(text: str, start: int, statement_ends: bool = False) -> int:
    """
    Where the bracket around `start` closes, at most WINDOW further on.

    Args:
        text: Script text.
        start: Where to start, just inside the bracket.
        statement_ends: Also stop at a semicolon reached outside every
            bracket. A call's arguments never hold one, so this bounds a
            bare address literal to its own statement instead of reading
            into the code that follows it.
    """

    depth = 0
    quote = ''
    at = start
    end = min(len(text), start + WINDOW)

    while at < end:
        character = text[at]

        if quote:
            if character == '\\':
                at += 1
            elif character == quote:
                quote = ''
        elif character in '"\'`':
            quote = character
        elif character in '([{':
            depth += 1
        elif character in ')]}':
            depth -= 1

            if depth < 0:
                return at

        elif statement_ends and depth == 0 and character == ';':
            return at

        at += 1

    return end


def keys_of(text: str, start: int) -> Tuple[str, ...]:
    """
    The names in the object that opens at `start`.
    """

    end = closing(text, start + 1)
    names: List[str] = []
    at = start + 1

    while at < end and len(names) < MAX_FIELDS:
        match = re.compile(r'''\s*["']?([A-Za-z_$][\w$\-\[\].]*)["']?\s*(?=[:,}])''').match(text, at)

        if match and match.group(1) not in names:
            names.append(match.group(1))

        depth = 0
        quote = ''

        while at < end:
            character = text[at]

            if quote:
                if character == '\\':
                    at += 1
                elif character == quote:
                    quote = ''
            elif character in '"\'`':
                quote = character
            elif character in '([{':
                depth += 1
            elif character in ')]}':
                depth -= 1
            elif character == ',' and depth == 0:
                break

            at += 1

        at += 1

    return tuple(names)


def object_after(text: str, pattern: str, start: int, end: int) -> Tuple[str, ...]:
    match = re.compile(pattern).search(text, start, end)

    return keys_of(text, match.end() - 1) if match else ()


def extended(text: str, value: str, end: int) -> Tuple[str, int]:
    """
    An address with what the script joins to it, and where that ends. A
    value joined to the middle of a word makes it a base, not an address,
    and is left out.
    """

    concat = CONCAT.match(text, end)

    if concat:
        close = closing(text, concat.end())
        inside = text[concat.end():close]

        for part in re.findall(r'''["'`][^"'`]*["'`]|[^,"'`]+''', inside):
            part = part.strip()

            if part[:1] in ('"', "'", '`'):
                value += marked(part[1:-1])
            elif part:
                if value[-1:] not in '/=-_.,':
                    return value, end

                value += VARIABLE

        return (value, close + 1) if re.fullmatch(rf'(?:https?://)?[A-Za-z0-9_\-./~%@+:?=&,\[\]{VARIABLE}]*', value) else (value.split(VARIABLE)[0], close + 1)

    for _ in range(8):
        joined = JOINED.match(text, end)

        if joined is None or value[-1:] not in '/=-_.,':
            break

        value, end = value + VARIABLE, joined.end()
        more = MORE.match(text, end)

        if more is None:
            break

        value, end = value + marked(more.group(2)), more.end()

    return value, end


def how(text: str, start: int, end: int) -> Tuple[Optional[str], Tuple[str, ...], Tuple[str, ...], bool]:
    """
    Method, query names and body fields of the call an address stands in,
    and whether it is a call at all.
    """

    before = text[max(0, start - 240):start]
    called = CALLED.search(before) is not None
    match = METHOD_CALL.search(before) or OPEN_CALL.search(before)
    method = METHODS.get(match.group(1).lower()) if match else None
    stop = closing(text, end, statement_ends=True)
    named = NAMED_METHOD.search(text, end, stop)

    if named is None and re.search(r'\burl["\']?\s*:\s*$', before):
        opened = before.rfind('{')
        named = NAMED_METHOD.search(before, opened) if opened >= 0 else None

    if named:
        method = METHODS[named.group(1).lower()]

    query = object_after(text, r'''\bparams["']?\s*:\s*\{''', end, stop)
    fields = object_after(text, r'''\b(?:body|data)["']?\s*:\s*(?:JSON\.stringify\(\s*)?\{''', end, stop)

    if match and method in ('POST', 'PUT', 'PATCH') and not fields:
        direct = re.compile(r'\s*,\s*(?:JSON\.stringify\(\s*)?\{').match(text, end)
        fields = keys_of(text, direct.end() - 1) if direct else ()

    if method is None and called:
        method = 'GET'

    return method, query, fields, bool(match or named or called)


def placed(value: str, script: str) -> Optional[str]:
    """
    Where a script a bundle names is. A name without a leading dot or slash
    is relative to a folder only the bundler knows; the bundle's own address
    shows it when both share a folder.
    """

    if value.startswith(('http', '/', './', '../')):
        return urljoin(script, value)

    first = value.split('/', 1)[0]
    parts = urlsplit(script).path.split('/')[:-1]

    if '/' in value and first in parts:
        return urljoin(script, '/'.join(parts[:parts.index(first)]) + '/' + value)

    return None


def chunk_name(text: str, at: int) -> List[str]:
    """
    The names webpack builds from its tables of chunk names and hashes:
    `"js/" + ({1: "users"}[e] || e) + "." + {1: "b1f"}[e] + ".js"`.
    """

    parts: List[Tuple[str, object]] = []
    tables: List[Dict[str, str]] = []
    term = re.compile(r'''\s*(?:(["'])([^"']{0,120})\1|(\()?\s*(\{)|\(?\s*([A-Za-z_$][\w$]*)\)?)''')

    for _ in range(12):
        match = term.match(text, at)

        if match is None:
            break

        if match.group(4):
            opened = match.end()
            close = text.find('}', opened)

            if close < 0 or close - opened > 400_000:
                break

            table = {}

            for entry in ENTRY.finditer(text, opened, close):
                key = entry.group(1) or entry.group(2)

                if re.fullmatch(r'\d+e\d+', key):
                    key = str(int(float(key)))

                table[key] = entry.group(3)

            tables.append(table)
            parts.append(('table', table))
            tail = re.compile(r'\}\s*\[\w+\](?:\s*\|\|\s*\w+)?\s*\)?').match(text, close)

            if tail is None:
                break

            at = tail.end()
        elif match.group(5):
            parts.append(('id', None))
            at = match.end()
        else:
            parts.append(('text', match.group(2)))
            at = match.end()

        plus = re.compile(r'\s*\+').match(text, at)

        if plus is None:
            break

        at = plus.end()

    if not tables or not parts or parts[-1][0] != 'text' or not str(parts[-1][1]).endswith('.js'):
        return []

    names = []

    for key in list(tables[-1])[:MAX_CHUNKS]:
        names.append(''.join(str(value) if kind == 'text' else key if kind == 'id' else value.get(key, key) for kind, value in parts))

    return names


def chunks(text: str, script: str) -> List[str]:
    """
    The scripts a bundle loads, as absolute addresses.
    """

    found: Dict[str, None] = {}

    def add(address: Optional[str]) -> None:
        if address and address != script and len(found) < MAX_CHUNKS:
            found.setdefault(address)

    for match in SCRIPT.finditer(text):
        value = match.group(2)
        imported = IMPORTED.search(text, max(0, match.start() - 60), match.start())
        add(urljoin(script, value) if imported and '/' not in value else placed(value, script))

    public = PUBLIC.search(text)

    for match in CHUNK_TABLE.finditer(text):
        for name in chunk_name(text, match.end()):
            add(placed(name, script) or (urljoin(script, public.group(1) + name) if public else None))

    return list(found)


XML_OPEN = re.compile(r'''\.open\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*["'`]([^"'`]+)["'`]''', re.I)

URL_BEFORE = re.compile(r'''(?:\bfetch|\baxios(?:\.\w+)?|\brequest|\.open\(\s*["']\w+["']\s*,)\s*\(?\s*["'`]([^"'`]+)["'`]''')

BODY_METHOD = re.compile(r'''\bmethod["']?\s*:\s*["'`](POST|PUT|PATCH)["'`]''', re.I)


def _xml_body(text: str, start: int) -> Optional[str]:
    """
    The string the script builds from `start`, a run of quoted pieces joined
    by `+`, with a value it splices in written as `x`; None when `start` is
    not a string or the result is not XML. So `"<a>" + v + "</a>"` reads as
    `<a>x</a>`, enough to test for entity processing.
    """

    at = start + re.match(r'\s*', text[start:]).end()

    if at >= len(text) or text[at] not in '"\'`':
        return None

    out: List[str] = []

    while at < len(text) and text[at] in '"\'`':
        quote = text[at]
        at += 1
        piece: List[str] = []

        while at < len(text) and text[at] != quote:
            if text[at] == '\\' and at + 1 < len(text):
                piece.append(text[at + 1])
                at += 2
            else:
                piece.append(text[at])
                at += 1

        out.append(''.join(piece))
        at += 1
        plus = re.match(r'\s*\+\s*', text[at:])

        if plus is None:
            break

        at += plus.end()

        if at < len(text) and text[at] not in '"\'`':
            token = re.match(r'[^,)}\]+]+', text[at:])

            if token is None:
                break

            at += token.end()
            out.append('x')
            follow = re.match(r'\s*\+\s*', text[at:])

            if follow is None:
                break

            at += follow.end()

    body = ''.join(out).strip()

    return body if re.match(r'(?:<\?xml\b[^>]*\?>\s*)?<[A-Za-z]', body) and '>' in body else None


def _site_path(url: str, page: str) -> Optional[str]:
    """The path of `url` on the page's own site, or None when it is elsewhere."""

    site = urlsplit(page)

    if re.match(r'(?:https?|wss?)://', url):
        parts = urlsplit(url)

        if (parts.scheme, parts.netloc) != (site.scheme, site.netloc):
            return None

        return parts.path or '/'

    return urlsplit(urljoin(page, url)).path or '/'


def xml_calls(text: str, page: str) -> List[Dict[str, str]]:
    """
    The XML-body requests a script makes: an `XMLHttpRequest` opened and sent
    with an XML string, or a `fetch`/`axios` call with an XML `body`. Each is
    `{method, path, body}` on the page's own site, so the XXE check can resend
    it. The body keeps the document's shape with a placeholder where a value
    is spliced in.
    """

    text = re.sub(r'\\u002[fF]|\\x2[fF]', '/', text).replace('\\/', '/')
    opens = [(match.start(), match.group(1).upper(), match.group(2)) for match in XML_OPEN.finditer(text)]
    out: Dict[Tuple[str, str], Dict[str, str]] = {}

    def add(method: str, url: str, body: str) -> None:
        path = _site_path(url, page)

        if path and (method, path) not in out and len(out) < 50:
            out[method, path] = {'method': method, 'path': path, 'body': body}

    for send in re.finditer(r'\.send\(', text):
        body = _xml_body(text, send.end())
        prior = [entry for entry in opens if entry[0] < send.start()]

        if body and prior:
            add(prior[-1][1], prior[-1][2], body)

    for field_body in re.finditer(r'''\bbody["']?\s*:\s*''', text):
        body = _xml_body(text, field_body.end())
        before = text[max(0, field_body.start() - 1500):field_body.start()]
        url = None

        for url_match in URL_BEFORE.finditer(before):
            url = url_match.group(1)

        if body and url:
            method = BODY_METHOD.search(text[max(0, field_body.start() - 400):field_body.start() + 400])
            add(method.group(1).upper() if method else 'POST', url, body)

    return list(out.values())


def read_script(text: str, script: str, page: str, bases: Tuple[str, ...] = (), only_calls: bool = False) -> Named:
    """
    What the script at `script` names, for a site whose page is `page`.

    Args:
        text: The code.
        script: Its own address; the page's for a script in the page.
        page: The page, for calls written without a leading slash.
        bases: Paths the script puts before the ones it calls.
        only_calls: Keep an absolute path only where it sits in a call
            (`fetch`, `axios`, `.open`, a method call); a bare path string
            is dropped. For a page's inline script, whose markup strings
            hold paths that are not endpoints, this keeps the real calls.
    """

    text = re.sub(r'\\u002[fF]|\\x2[fF]', '/', text).replace('\\/', '/')
    site = urlsplit(page)
    own = (site.scheme, site.netloc)
    found = Named(scripts=chunks(text, script))
    calls: Dict[Tuple[Optional[str], str], Call] = {}
    elsewhere: Dict[Tuple[Optional[str], str], Call] = {}
    files: Dict[str, None] = {}
    taken = 0
    scanned = 0
    places = sorted([*((match, False) for match in ROOTED.finditer(text)), *((match, True) for match in RELATIVE.finditer(text))], key=lambda item: item[0].start(1))

    def keep(into: Dict[Tuple[Optional[str], str], Call], call: Call) -> None:
        known = into.get((call.method, call.address))

        if known:
            into[call.method, call.address] = known._replace(query=tuple(dict.fromkeys(known.query + call.query)), fields=tuple(dict.fromkeys(known.fields + call.fields)))
        elif len(into) < MAX_ADDRESSES:
            into[call.method, call.address] = call

    for match, relative in places:
        start = match.start(1)

        if start < taken:
            continue

        value, end = extended(text, marked(match.group(2)), match.end())
        host = ''
        based = value.startswith(VARIABLE)

        if based:
            value = value[1:]

        if re.match(r'(?:https?|wss?)://', value):
            parts = urlsplit(value)
            scheme = {'ws': 'http', 'wss': 'https'}.get(parts.scheme, parts.scheme)

            if (scheme, parts.netloc) != own:
                host = f'{parts.scheme}://{parts.netloc}'

            value = value[len(f'{parts.scheme}://{parts.netloc}'):] or '/'

        path = value.split('?', 1)[0]
        low = path.lower()

        if len(value) < 2 or '//' in path or re.search(r'[A-Za-z]', path) is None or low.endswith((*MEDIA, '.js', '.mjs')):
            continue

        if re.search(rf'[A-Za-z0-9]{VARIABLE}', path):
            continue

        taken = end
        scanned += 1

        if scanned > MAX_PLACES:
            break

        method, query, fields, called = how(text, start, end)

        if only_calls and not relative and not called:
            continue

        if host:
            if called or AN_API.search(host.split('//')[1]) or AN_API.search(path):
                keep(elsewhere, Call(method, host + value, query, fields))

            continue

        if relative:
            options = [f'{base}/{value}' for base in bases] or [urlsplit(urljoin(page, value)).path + (f'?{value.split("?", 1)[1]}' if '?' in value else '')]
        else:
            under = [] if any(value == base or value.startswith(f'{base}/') for base in bases) else [f'{base}{value}' for base in bases]
            options = [value, *under]

        for option in options:
            if low.endswith(FILES):
                files.setdefault(f'{site.scheme}://{site.netloc}{option}')
            else:
                keep(calls, Call(method, option, query, fields))

    found.calls = list(calls.values())
    found.files = list(files)[:MAX_ADDRESSES]
    found.elsewhere = list(elsewhere.values())
    named = None

    for named in MAP.finditer(text):
        pass

    if named and not named.group(1).startswith('data:'):
        found.map = urljoin(script, named.group(1))

    return found


def map_sources(body: str) -> List[str]:
    """
    The original code a source map carries, without installed packages.
    """

    try:
        data = json.loads(body)
        names = data.get('sources') or []
        texts = data.get('sourcesContent') or []
    except (ValueError, AttributeError, RecursionError):
        return []

    if not isinstance(names, list) or not isinstance(texts, list):
        return []

    return [text for name, text in zip(names, texts) if isinstance(text, str) and 'node_modules' not in str(name)]
