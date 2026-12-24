"""
Addresses public web archives remember of a host (Wayback Machine CDX).
"""

import json
import re

from typing import Any, Dict, List
from urllib.parse import urlencode, urlsplit


ASKED = 5_000

KEPT = 1_000

STATIC = re.compile(r'\.(?:png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|css|mp[34]|webm|map)$', re.I)

NOTABLE = re.compile(
    r'\.(?:bak|old|orig|backup|swp|sql|sqlite|db|zip|tar|t?gz|rar|7z|env|ini|conf|cfg|ya?ml|log|pem|key|pfx|xlsx?|csv)$'
    r'|/\.(?:git|svn|env|aws|htpasswd)|/(?:admin|debug|swagger|actuator|graphql|phpinfo|backup)\b', re.I,
)


def archive_url(host: str, below: bool) -> str:
    query = {'url': host, 'matchType': 'domain' if below else 'host', 'output': 'json', 'fl': 'original,statuscode,timestamp', 'collapse': 'urlkey', 'limit': ASKED}

    return f'https://web.archive.org/cdx/search/cdx?{urlencode(query)}'


def read_archive(host: str, body: str) -> Dict[str, Any]:
    """
    The addresses, those worth a look first; images, fonts and styles are
    left out.
    """

    rows = json.loads(body or '[]')

    if not isinstance(rows, list):
        raise ValueError('the answer is not a list')

    urls: Dict[str, Dict[str, Any]] = {}

    for row in rows[1:]:
        if not isinstance(row, list) or len(row) < 3:
            continue

        try:
            parts = urlsplit(str(row[0]))
            name = (parts.hostname or '').lower()

        except ValueError:
            continue

        if parts.scheme not in ('http', 'https') or not (name == host or name.endswith(f'.{host}')) or STATIC.search(parts.path):
            continue

        url = re.sub(r'^(http://[^/?#]+):80(?=[/?#]|$)|^(https://[^/?#]+):443(?=[/?#]|$)', lambda match: match[1] or match[2], str(row[0]))[:2_000]
        urls.setdefault(url, {
            'url':     url,
            'seen':    f'{row[2][:4]}-{row[2][4:6]}' if len(str(row[2])) >= 6 else None,
            'notable': bool(NOTABLE.search(parts.path)),
            'params':  bool(parts.query),
        })

    ordered = sorted(urls.values(), key=lambda item: (not item['notable'], not item['params']))

    return {'urls': ordered[:KEPT], 'total': len(ordered), 'capped': len(rows) - 1 >= ASKED}
