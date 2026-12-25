"""
Login recipes of session profiles (`docs/guides/session-profiles.md`).

A recipe is a few requests that sign a test identity in: each may take
values out of its answer (a header, a JSON field, a regex match), and
the profile's headers are then rebuilt from templates such as
`Bearer {{token}}`. Credentials appear in a recipe only as references
(`{{password}}`); their values live in the profile's encrypted store.
Everything here is pure: rendering, turning values back into references,
scrubbing what is recorded, reading answers, and drafting a recipe step
from a captured request.
"""

import html
import json
import re

from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit

from app.core.sessions.profile import JarCookie


PLACEHOLDER = re.compile(r'\{\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\s*\}\}')

ENTITY = re.compile(r'&(?:#\d+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);')

MIN_SECRET_CHARS = 4

CREDENTIAL_FIELDS = frozenset({
    'username', 'user', 'login', 'email', 'password', 'passwd', 'pass', 'pwd',
    'secret', 'otp', 'totp', 'code', 'pin', 'passcode', 'client_secret', 'api_key', 'apikey',
})

DROPPED_HEADERS = frozenset({
    'cookie', 'content-length', 'host', 'connection', 'keep-alive', 'proxy-connection',
    'transfer-encoding', 'te', 'upgrade', 'accept-encoding', 'if-none-match', 'if-modified-since',
})


class LoginError(Exception):
    """
    A recipe that cannot run: a missing value, an extraction that found
    nothing, or an answer it did not expect.
    """


@dataclass(frozen=True)
class Extraction:
    """
    Take a value out of an answer.

    Attributes:
        name: The value's name, used as `{{name}}` later.
        source: header (a response header), json (a dotted path into a JSON
            body, `data.items.0.token`), regex (the first group of a match
            in the body, or the whole match).
        expr: Header name, JSON path or regular expression.
    """

    name:   str
    source: str
    expr:   str


def references(text: Optional[str]) -> List[str]:
    """
    The value names a template refers to, in order.
    """

    return [match.group(1) for match in PLACEHOLDER.finditer(text or '')]


def render(text: Optional[str], values: Mapping[str, str], encode: Callable[[str], str] = str) -> Optional[str]:
    """
    Fill `{{name}}` references, each value written as `encode` says.

    Raises:
        LoginError: A reference has no value.
    """

    if text is None:
        return None

    def fill(match: re.Match) -> str:
        name = match.group(1)

        if name not in values:
            raise LoginError(f'No value named {name}: add it to the profile\'s secrets or take it from an earlier step')

        return encode(values[name])

    return PLACEHOLDER.sub(fill, text)


def render_url(text: str, values: Mapping[str, str]) -> str:
    """
    Fill an address. A value that is a whole query parameter is encoded
    where it would break the query, and what is encoded already stays.
    """

    address, mark, query = text.partition('?')
    pairs = []

    for pair in query.split('&'):
        name, equals, value = pair.partition('=')
        whole = PLACEHOLDER.fullmatch(value.strip()) is not None
        pairs.append(f'{render(name, values)}{equals}{render(value, values, lambda item: quote(item, safe="%/:?=,;@!$*()\'")) if whole else render(value, values)}')

    return f'{render(address, values)}{mark}{"&".join(pairs)}'


def render_body(text: Optional[str], content_type: str, values: Mapping[str, str]) -> Optional[str]:
    """
    Fill a body the way its type writes values: URL-encoded in a form,
    escaped in JSON. A body that is one reference is sent as it is.
    """

    if text is None or PLACEHOLDER.fullmatch(text.strip()):
        return render(text, values)

    if 'x-www-form-urlencoded' in content_type.lower():
        return render(text, values, quote_plus)

    if 'json' in content_type.lower():
        return render(text, values, lambda value: json.dumps(value, ensure_ascii=False)[1:-1])

    return render(text, values)


def forms(value: str) -> List[str]:
    """
    The ways a secret may be written on the wire: as is, URL-encoded and
    JSON-escaped; longest first.
    """

    variants = {value, quote_plus(value), quote(value, safe=''), json.dumps(value)[1:-1]}

    return sorted(variants, key=len, reverse=True)


def to_references(text: Optional[str], secrets: Mapping[str, str]) -> Optional[str]:
    """
    Replace every secret value written in `text` with its reference, so a
    recipe never stores a credential. Values shorter than four
    characters are left alone: replacing them would rewrite ordinary text.
    """

    if not text:
        return text

    for name, value in sorted(secrets.items(), key=lambda item: len(item[1]), reverse=True):
        if len(value) < MIN_SECRET_CHARS:
            continue

        for form in forms(value):
            text = text.replace(form, f'{{{{{name}}}}}')

    return text


def scrub_bytes(data: Optional[bytes], secrets: Mapping[str, str]) -> Optional[bytes]:
    """
    Recorded bytes with every secret value replaced by its reference.
    """

    if not data:
        return data

    for name, value in sorted(secrets.items(), key=lambda item: len(item[1]), reverse=True):
        if len(value) < MIN_SECRET_CHARS:
            continue

        for form in forms(value):
            data = data.replace(form.encode('utf-8'), f'{{{{{name}}}}}'.encode())

    return data


def scrub_flow(values: Dict[str, Any], secrets: Mapping[str, str]) -> Dict[str, Any]:
    """
    A flow about to be recorded, with the credentials it carried replaced
    by references (path, query, headers and bodies).
    """

    if not secrets:
        return values

    values = dict(values)
    values['path'] = to_references(values.get('path'), secrets)
    values['query'] = to_references(values.get('query'), secrets)

    for side in ('request_headers', 'response_headers'):
        values[side] = [[name, to_references(value, secrets)] for name, value in values.get(side) or []]

    for side in ('request_body', 'response_body'):
        values[side] = scrub_bytes(values.get(side), secrets)

    return values


def header_value(headers: Sequence[Sequence[str]], name: str) -> Optional[str]:
    """
    The first header of that name, any case.
    """

    wanted = name.lower()

    return next((value for key, value in headers if key.lower() == wanted), None)


def json_path(document: Any, path: str) -> Any:
    """
    Follow a dotted path (`data.items.0.token`) into parsed JSON; None
    when it leads nowhere.
    """

    current = document

    for part in [piece for piece in path.split('.') if piece]:
        if isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        elif isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None

    return current


def extract(rule: Extraction, headers: Sequence[Sequence[str]], body: str) -> Optional[str]:
    """
    The value a rule takes out of an answer, None when it is not there.
    """

    if rule.source == 'header':
        return header_value(headers, rule.expr)

    if rule.source == 'json':
        try:
            found = json_path(json.loads(body), rule.expr)

        except ValueError:
            return None

        return None if found is None or isinstance(found, (dict, list)) else str(found)

    match = re.search(rule.expr, body)

    if match is None:
        return None

    found = match.group(1) if match.groups() else match.group(0)

    if found is None or 'html' not in (header_value(headers, 'content-type') or '').lower():
        return found

    return ENTITY.sub(lambda entity: html.unescape(entity.group(0)), found)


def set_cookies(headers: Sequence[Sequence[str]], host: str) -> List[JarCookie]:
    """
    The cookies an answer sets, as jar entries (host-only without a
    Domain attribute). Cookies being deleted are left out.
    """

    jar = []

    for name, value in headers:
        if name.lower() != 'set-cookie' or '=' not in value:
            continue

        first, *attributes = [part.strip() for part in value.split(';')]
        cookie_name, cookie_value = first.split('=', 1)
        domain, path, deleted = None, '/', False

        for attribute in attributes:
            key, _, setting = attribute.partition('=')
            key = key.strip().lower()

            if key == 'domain' and setting:
                domain = setting.strip().lstrip('.')
            elif key == 'path' and setting.startswith('/'):
                path = setting.strip()
            elif key == 'max-age' and setting.strip().lstrip('-').isdigit() and int(setting) <= 0:
                deleted = True

        if cookie_name.strip() and not deleted:
            jar.append(JarCookie(name=cookie_name.strip(), value=cookie_value.strip(), domain=domain or host, path=path, host_only=domain is None))

    return jar


def merge_jar(stored: Sequence[JarCookie], received: Sequence[JarCookie]) -> List[JarCookie]:
    """
    The jar after an answer: a received cookie replaces the stored one
    with the same name, domain and path.
    """

    keyed = {(cookie.name, cookie.domain.lower(), cookie.path): cookie for cookie in stored}

    for cookie in received:
        keyed[(cookie.name, cookie.domain.lower(), cookie.path)] = cookie

    return list(keyed.values())


def lift_credentials(body: Optional[str], content_type: str, secrets: Dict[str, str]) -> Optional[str]:
    """
    A captured request body with its credential fields (username,
    password, otp…) moved into `secrets` and replaced by references.
    Form and JSON bodies are understood; other bodies only get known
    secrets replaced.
    """

    if not body:
        return body

    if 'json' in content_type:
        try:
            document = json.loads(body)

        except ValueError:
            return to_references(body, secrets)

        if isinstance(document, dict):
            for key, value in document.items():
                if key.lower() in CREDENTIAL_FIELDS and isinstance(value, str) and value:
                    secrets[safe_name(key)] = value
                    document[key] = f'{{{{{safe_name(key)}}}}}'

            return to_references(json.dumps(document), secrets)

    if 'x-www-form-urlencoded' in content_type:
        pairs = parse_qsl(body, keep_blank_values=True)
        lifted = []

        for key, value in pairs:
            if key.lower() in CREDENTIAL_FIELDS and value:
                secrets[safe_name(key)] = value
                value = f'{{{{{safe_name(key)}}}}}'

            lifted.append((key, value))

        encoded = urlencode(lifted, safe='{}')

        return to_references(encoded, secrets)

    return to_references(body, secrets)


def safe_name(field: str) -> str:
    """
    A reference name for a form or JSON field.
    """

    name = re.sub(r'[^A-Za-z0-9_]', '_', field)[:64] or 'value'

    return name if not name[0].isdigit() else f'v_{name}'[:64]


def draft_step(method: str, url: str, headers: Sequence[Tuple[str, str]], body: Optional[str], secrets: Dict[str, str]) -> Dict[str, Any]:
    """
    A recipe step from a captured request: cookies, hop-by-hop and cache
    headers dropped (the jar sends cookies), credentials lifted into
    `secrets` and referenced, an Authorization header kept only as a
    reference.
    """

    content_type = (header_value(headers, 'content-type') or '').lower()
    kept = []

    for name, value in headers:
        lower = name.lower()

        if lower in DROPPED_HEADERS:
            continue

        if lower == 'authorization':
            secrets['authorization'] = value
            value = '{{authorization}}'

        kept.append([name, to_references(value, secrets) or ''])

    return {
        'name':          urlsplit(url).path or '/',
        'method':        method.upper(),
        'url':           to_references(url, secrets),
        'headers':       kept,
        'body':          lift_credentials(body, content_type, secrets),
        'extract':       [],
        'expect_status': None,
    }
