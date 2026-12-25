"""
Typed scope entries (`docs/design/engagement-safety.md`, slice C).

An entry is one line of a program's scope as the researcher or the
provider wrote it, kept exactly, with what Phantom understands of it:

- `host` (`api.example.com`), `wildcard` (`*.example.com`), `ip`, `cidr`:
  network destinations, matched as scope patterns; all but a range may
  name a port (`api.example.com:8443`);
- `url` (`https://app.example.com/api/`): a scheme, host, port and path
  prefix; only requests under that prefix match;
- `app` (a mobile bundle id, a store link) and `other` (anything else a
  provider lists): recorded with their eligibility, never a network
  destination, so they authorise no traffic.

Each entry includes or excludes, carries its bounty eligibility, where it
came from, the provider's own wording, and optional first and last days.
An entry outside its dates is kept but not in effect. Out-of-scope
entries always win.
"""

import ipaddress
import posixpath
import re

from dataclasses import dataclass
from datetime import date
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import quote, unquote, urlsplit

from app.core.exceptions import InvalidValueError
from app.core.scope_patterns import is_valid_scope_pattern, normalize_host, normalize_scope_pattern, split_port


PATTERN_LIKE = re.compile(r'^(?:[^\s/]*\*[^\s/]*|[0-9a-fA-F.:]+/[0-9]+)$')
"""
A value meant as a wildcard or a range: refused when it is not a valid
one, unless its kind is given as `other`.
"""

KINDS = ('host', 'wildcard', 'ip', 'cidr', 'url', 'app', 'other')

NETWORK_KINDS = frozenset({'host', 'wildcard', 'ip', 'cidr'})

ELIGIBILITY = ('eligible', 'ineligible', 'unknown')

DEFAULT_PORTS = {'http': 80, 'https': 443}

MAX_VALUE = 2048

MAX_NOTE = 1000

SOURCE = re.compile(r'^(manual|import:[a-z0-9_-]{1,32})$')


@dataclass(frozen=True)
class UrlPrefix:
    """
    A normalized URL prefix: scheme, host, port and a path ending at a
    segment boundary.
    """

    scheme: str
    host:   str
    port:   int
    path:   str

    def text(self) -> str:
        port = '' if DEFAULT_PORTS.get(self.scheme) == self.port else f':{self.port}'

        return f'{self.scheme}://{self.host}{port}{self.path}'

    def covers(self, other: 'UrlPrefix') -> bool:
        """
        Whether a request URL falls under this prefix.
        """

        if (self.scheme, self.host, self.port) != (other.scheme, other.host, other.port):
            return False

        return other.path == self.path or other.path.startswith(self.path if self.path.endswith('/') else f'{self.path}/')


def normalize_path(path: str) -> str:
    """
    A path as servers route it: percent-decoded once for comparison,
    dot segments resolved, repeated slashes collapsed, re-encoded.
    """

    decoded = unquote(path or '/')
    collapsed = re.sub(r'/+', '/', decoded.replace('\\', '/'))
    resolved = posixpath.normpath(collapsed) if collapsed not in ('', '/') else '/'

    if collapsed.endswith('/') and resolved != '/':
        resolved += '/'

    return quote(resolved if resolved.startswith('/') else f'/{resolved}', safe="/-._~!$&'()*+,;=:@%")


def parse_url(value: str) -> Optional[UrlPrefix]:
    """
    A URL as a prefix, None when it is not an http(s) URL with a host.
    The query and fragment are dropped: prefixes are paths.
    """

    try:
        parts = urlsplit(value.strip())
        port = parts.port

    except ValueError:
        return None

    scheme = (parts.scheme or '').lower()

    if scheme not in DEFAULT_PORTS or not parts.hostname:
        return None

    return UrlPrefix(scheme, normalize_host(parts.hostname), port or DEFAULT_PORTS[scheme], normalize_path(parts.path))


def pattern_problem(value: str) -> str:
    """
    Why a value meant as a host pattern is not one.
    """

    try:
        normalize_scope_pattern(value)

    except ValueError as error:
        return str(error)

    return f'{value!r} is not a scope pattern'


IPV4_SHAPE = re.compile(r'^\d+(?:\.\d+)+(?::\d+)?$')
"""
Numbers joined by dots, however many: they must be a real IPv4 address
or are refused, never read as a host name.
"""


def impossible_address(raw: str) -> bool:
    """
    Whether a value plainly tries to be a URL or an IP address but cannot
    be one (999.1.1.1, four colons, http://[bad), so it is refused instead
    of kept as free text. Genuine free text, which attempts neither, is
    left alone.
    """

    if '://' in raw:
        return parse_url(raw) is None

    if IPV4_SHAPE.match(raw):
        try:
            ipaddress.IPv4Address(raw.split(':')[0])

        except ValueError:
            return True

        return False

    looks_ipv6 = '::' in raw or (raw.count(':') >= 2 and '.' not in raw.split('/')[0])

    if looks_ipv6:
        core = raw[1:raw.index(']')] if raw.startswith('[') and ']' in raw else raw.split('/')[0]

        try:
            ipaddress.IPv6Address(core)

        except ValueError:
            return True

    return False


def detect_kind(value: str) -> str:
    """
    What an entry is, read from its text.
    """

    text = value.strip()

    if '://' in text:
        return 'url' if parse_url(text) else 'other'

    if not is_valid_scope_pattern(text):
        return 'other'

    pattern, _port = split_port(normalize_scope_pattern(text))

    if pattern.startswith('*.'):
        return 'wildcard'

    if '/' in pattern:
        return 'cidr'

    try:
        ipaddress.ip_address(pattern.strip('[]'))

        return 'ip'

    except ValueError:
        return 'host'


@dataclass(frozen=True)
class ScopeEntry:
    """
    One scope entry, normalized.
    """

    value:       str
    kind:        str
    effect:      str = 'include'
    eligibility: str = 'unknown'
    source:      str = 'manual'
    note:        Optional[str] = None
    starts_on:   Optional[date] = None
    ends_on:     Optional[date] = None

    def in_effect(self, today: date) -> bool:
        """
        Whether the entry applies on a day.
        """

        return (self.starts_on is None or today >= self.starts_on) and (self.ends_on is None or today <= self.ends_on)

    def to_json(self) -> Dict[str, Any]:
        return {
            'value': self.value, 'kind': self.kind, 'effect': self.effect, 'eligibility': self.eligibility, 'source': self.source,
            'note': self.note, 'starts_on': self.starts_on.isoformat() if self.starts_on else None, 'ends_on': self.ends_on.isoformat() if self.ends_on else None,
        }


def entry_from(data: Mapping[str, Any]) -> ScopeEntry:
    """
    A validated, normalized entry from its submitted form.

    Raises:
        InvalidValueError: Unknown kind, a value that is not what its kind
            says, an unknown eligibility or source, or end before start.
    """

    raw = str(data.get('value') or '').strip()

    if not raw or len(raw) > MAX_VALUE:
        raise InvalidValueError(f'An entry needs a value of at most {MAX_VALUE} characters', details={'field': 'value'})

    if not data.get('kind') and impossible_address(raw):
        raise InvalidValueError(f'{raw!r} is not a valid address, URL or host pattern', details={'field': 'value'})

    kind = str(data.get('kind') or detect_kind(raw))

    if kind == 'other' and not data.get('kind') and PATTERN_LIKE.match(raw):
        raise InvalidValueError(pattern_problem(raw), details={'field': 'value'})

    if kind not in KINDS:
        raise InvalidValueError(f'kind is one of {", ".join(KINDS)}', details={'field': 'kind'})

    if kind in NETWORK_KINDS:
        if not is_valid_scope_pattern(raw) or detect_kind(raw) != kind:
            raise InvalidValueError(f'{raw!r} is not a valid {kind} entry', details={'field': 'value', 'kind': kind})

        value = normalize_scope_pattern(raw)

    elif kind == 'url':
        prefix = parse_url(raw)

        if prefix is None:
            raise InvalidValueError('A URL entry is an http or https URL with a host', details={'field': 'value'})

        value = prefix.text()

    else:
        value = raw

    effect = str(data.get('effect') or 'include')
    eligibility = str(data.get('eligibility') or 'unknown')
    source = str(data.get('source') or 'manual')

    if effect not in ('include', 'exclude'):
        raise InvalidValueError('effect is include or exclude', details={'field': 'effect'})

    if eligibility not in ELIGIBILITY:
        raise InvalidValueError(f'eligibility is one of {", ".join(ELIGIBILITY)}', details={'field': 'eligibility'})

    if not SOURCE.match(source):
        raise InvalidValueError('source is manual or import:<platform>', details={'field': 'source'})

    starts_on = _date(data.get('starts_on'), 'starts_on')
    ends_on = _date(data.get('ends_on'), 'ends_on')

    if starts_on and ends_on and ends_on < starts_on:
        raise InvalidValueError('An entry cannot end before it starts', details={'field': 'ends_on'})

    note = data.get('note')
    note = str(note).strip()[:MAX_NOTE] if note else None

    return ScopeEntry(value, kind, effect, eligibility, source, note, starts_on, ends_on)


def _date(value: Any, field_name: str) -> Optional[date]:
    if value in (None, ''):
        return None

    if isinstance(value, date):
        return value

    try:
        return date.fromisoformat(str(value))

    except ValueError as error:
        raise InvalidValueError(f'{field_name} must be YYYY-MM-DD', details={'field': field_name}) from error


def effective_rules(entries: Iterable[ScopeEntry], today: date) -> Dict[str, List[str]]:
    """
    The workspace scope in effect on a day, in the stored rules shape:
    network entries as patterns, URL entries as prefixes, app and other
    entries left out, except an `other` exclusion (a legacy pattern),
    which stays an exclusion: exclusions are never dropped.

    Returns:
        {in, out, in_urls, out_urls}.
    """

    rules: Dict[str, List[str]] = {'in': [], 'out': [], 'in_urls': [], 'out_urls': []}

    for entry in entries:
        if not entry.in_effect(today):
            continue

        if entry.kind == 'other' and entry.effect == 'exclude' and '://' not in entry.value:
            if entry.value not in rules['out']:
                rules['out'].append(entry.value)

            continue

        if entry.kind not in NETWORK_KINDS | {'url'}:
            continue

        side = 'in' if entry.effect == 'include' else 'out'
        key = side if entry.kind in NETWORK_KINDS else f'{side}_urls'

        if entry.value not in rules[key]:
            rules[key].append(entry.value)

    return rules


def same_rules(first: Optional[Mapping[str, Any]], second: Optional[Mapping[str, Any]]) -> bool:
    """
    Whether two stored scopes are the same, missing lists read as empty.
    """

    keys = ('in', 'out', 'in_urls', 'out_urls')

    return all(list((first or {}).get(key) or []) == list((second or {}).get(key) or []) for key in keys)


def entries_from_rules(rules: Mapping[str, Any]) -> List[ScopeEntry]:
    """
    Entries for scope rules stored before entries existed (manual, unknown
    eligibility, no dates); invalid legacy patterns become `other`, kept
    for the record but authorising nothing.
    """

    found: List[ScopeEntry] = []

    for side, effect in (('in', 'include'), ('out', 'exclude')):
        for pattern in rules.get(side) or []:
            text = str(pattern).strip()

            if text:
                kind = detect_kind(text)
                value = normalize_scope_pattern(text) if kind in NETWORK_KINDS else text
                found.append(ScopeEntry(value, kind, effect))

    return found


def changed_days(entries: Iterable[ScopeEntry]) -> Tuple[date, ...]:
    """
    The days on which some entry starts or stops applying.
    """

    days = set()

    for entry in entries:
        if entry.starts_on:
            days.add(entry.starts_on)

        if entry.ends_on:
            days.add(entry.ends_on)

    return tuple(sorted(days))
