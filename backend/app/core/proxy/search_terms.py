"""
The search language of HTTP history (`docs/guides/proxy/history.md`).

A search is words and operators:

    login type:json body:"session expired" since:2026-11-30 until:2026-12-01T18:00

- free words match the host or the path (case-insensitive substring); a
  number also matches that port or status, and `host:port` both;
- `status:` matches a status (`404`) or a family (`4xx`);
- `method:`, `host:`, `path:` and `port:` match that part of the request;
- `type:` matches the response content type (`json`, `text/html`);
- `body:` matches the stored request or response body (case-sensitive
  bytes, as captured: a compressed body only matches once decoded, which
  stored bodies are not);
- `since:` and `until:` bound the capture time, as a date (whole day,
  UTC) or a date and time;
- `source:` keeps traffic of one origin: `browser` (captured by the
  proxy), `repeater` or `replay` (sent from the workstation), `intruder`
  (attack results saved to history), `import` (HAR) or `scan` (requests
  a scan sent with Record in history on);
- `label:` keeps traffic captured under one session label (`label:admin`),
  case-insensitive; `label:none` keeps traffic captured without one.

Quotes keep spaces inside a value. An operator the language does not
know stays a free word, so nothing a user types is silently dropped.
"""

import re

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import List, Optional


TOKEN = re.compile(r'(\w+):"([^"]*)"|(\w+):(\S+)|"([^"]*)"|(\S+)')

MAX_VALUE = 200

FAMILY = re.compile(r'^([1-5])(?:xx)?$', re.IGNORECASE)

SOURCES = {'browser': 'proxy', 'proxy': 'proxy', 'repeater': 'replay', 'replay': 'replay', 'intruder': 'intruder', 'import': 'import', 'har': 'import', 'scan': 'scan'}


@dataclass(frozen=True)
class SearchTerms:
    """
    A parsed search.
    """

    text:   Optional[str] = None
    mime:   Optional[str] = None
    body:   Optional[str] = None
    since:  Optional[datetime] = None
    until:  Optional[datetime] = None
    source: Optional[str] = None
    label:  Optional[str] = None
    status: Optional[int] = None
    family: Optional[int] = None
    method: Optional[str] = None
    host:   Optional[str] = None
    path:   Optional[str] = None
    port:   Optional[int] = None

    @property
    def empty(self) -> bool:
        return not any((self.text, self.mime, self.body, self.since, self.until, self.source, self.label, self.status, self.family, self.method, self.host, self.path, self.port))


def moment(value: str, end: bool) -> Optional[datetime]:
    """
    A time bound from a date or a date and time; a bare date covers the
    whole day. None when it is not a date.
    """

    try:
        if 'T' in value or ' ' in value or ':' in value:
            parsed = datetime.fromisoformat(value.replace(' ', 'T'))

            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

        day = date.fromisoformat(value)

    except ValueError:
        return None

    start = datetime.combine(day, time.min, tzinfo=timezone.utc)

    return start + timedelta(days=1) if end else start


def parse_search(search: Optional[str]) -> SearchTerms:
    """
    The words and operators of a search.
    """

    if not search or not search.strip():
        return SearchTerms()

    words: List[str] = []
    values = {'mime': None, 'body': None, 'since': None, 'until': None, 'source': None, 'label': None, 'status': None, 'family': None, 'method': None, 'host': None, 'path': None, 'port': None}

    for match in TOKEN.finditer(search):
        key = (match.group(1) or match.group(3) or '').lower()
        value = (match.group(2) if match.group(1) else match.group(4)) or ''
        value = value[:MAX_VALUE]

        if key == 'type' and value:
            values['mime'] = value.lower()

        elif key == 'body' and value:
            values['body'] = value

        elif key == 'source' and value.lower() in SOURCES:
            values['source'] = SOURCES[value.lower()]

        elif key == 'label' and value:
            values['label'] = value.lower()

        elif key == 'status' and FAMILY.match(value):
            values['family'] = int(value[0])

        elif key == 'status' and re.fullmatch(r'[1-5]\d\d', value):
            values['status'] = int(value)

        elif key == 'port' and value.isascii() and value.isdigit() and int(value) <= 65535:
            values['port'] = int(value)

        elif key == 'method' and value:
            values['method'] = value.upper()

        elif key in ('host', 'path') and value:
            values[key] = value.lower()

        elif key in ('since', 'until') and moment(value, key == 'until'):
            values[key] = moment(value, key == 'until')

        else:
            words.append(match.group(0).strip('"') if not key else match.group(0))

    text = ' '.join(words).strip() or None

    return SearchTerms(text=text, mime=values['mime'], body=values['body'], since=values['since'], until=values['until'], source=values['source'], label=values['label'], status=values['status'], family=values['family'], method=values['method'], host=values['host'], path=values['path'], port=values['port'])
