"""
Scope files of private engagements (`docs/guides/programs.md`): the
scope a client or program wrote down, read into the same items a
platform's structured scope gives.

Three forms are read:

- JSON: a list of strings or of objects with `identifier` (or `asset`,
  `target`), optional `in_scope` (default true), `asset_type`, `bounty`
  and `instruction`;
- CSV with a header naming `identifier` (or `asset`, `target`) and
  optionally `in_scope`, `asset_type`, `instruction`;
- plain lines: one asset per line, a line starting with `#` and the
  rest of a line after ` #` are comments, and a line
  starting with `-` or `!` (or `out:`) is an exclusion (`in:` may mark
  an inclusion).

The asset type is taken from the item when given, else guessed from the
text: a wildcard, a CIDR range, an IP address, a URL or a domain. An
item's id is its asset, so editing the file keeps the differences true.
"""

import csv
import io
import ipaddress
import json

from typing import Any, List, Optional

from app.core.bounty.types import ProviderScope
from app.core.exceptions import InvalidValueError


MAX_ITEMS = 500

TRUE = {'true', 'yes', 'y', '1', 'in', 'include', 'included', 'in_scope'}


def guess_type(identifier: str) -> str:
    """
    The asset type the text looks like.
    """

    value = identifier.strip()

    if value.startswith('*.'):
        return 'WILDCARD'

    if '://' in value:
        return 'URL'

    try:
        network = ipaddress.ip_network(value, strict=False)

        return 'CIDR' if '/' in value and network.num_addresses > 1 else 'IP_ADDRESS'

    except ValueError:
        pass

    return 'DOMAIN' if '.' in value and ' ' not in value else 'OTHER'


def item(identifier: str, index: int, in_scope: bool = True, asset_type: Optional[str] = None, bounty: Optional[bool] = None, instruction: Optional[str] = None) -> ProviderScope:
    identifier = identifier.strip()

    return ProviderScope(
        provider_id = identifier.lower(),
        asset_type  = (asset_type or guess_type(identifier)).upper(),
        identifier  = identifier,
        in_scope    = in_scope,
        bounty      = bounty,
        instruction = instruction or None,
    )


def flag(value: Any, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value

    if value is None or str(value).strip() == '':
        return default

    return str(value).strip().lower() in TRUE


def from_json(document: Any) -> List[ProviderScope]:
    if isinstance(document, dict):
        document = document.get('scope') or document.get('targets') or document.get('items') or []

    if not isinstance(document, list):
        raise InvalidValueError('A JSON scope file is a list of assets', details={'field': 'scope'})

    found = []

    for index, entry in enumerate(document):
        if isinstance(entry, str):
            found.append(item(entry, index))
        elif isinstance(entry, dict):
            identifier = entry.get('identifier') or entry.get('asset') or entry.get('target')

            if not identifier:
                raise InvalidValueError(f'Item {index + 1} of the scope file has no identifier', details={'field': 'scope', 'item': index + 1})

            bounty = entry.get('bounty')
            found.append(item(str(identifier), index, flag(entry.get('in_scope')), entry.get('asset_type'), bounty if isinstance(bounty, bool) else None, entry.get('instruction')))

    return found


def from_csv(text: str) -> List[ProviderScope]:
    rows = list(csv.DictReader(io.StringIO(text)))
    found = []

    for index, row in enumerate(rows):
        row = {(key or '').strip().lower(): (value or '').strip() for key, value in row.items()}
        identifier = row.get('identifier') or row.get('asset') or row.get('target')

        if identifier:
            found.append(item(identifier, index, flag(row.get('in_scope')), row.get('asset_type') or None, None, row.get('instruction') or None))

    return found


def from_lines(text: str) -> List[ProviderScope]:
    found = []

    for line in text.splitlines():
        value = line.strip()

        if not value or value.startswith('#'):
            continue

        value = value.split(' #', 1)[0].strip()

        in_scope = True
        lowered = value.lower()

        if value[0] in '-!':
            in_scope, value = False, value[1:].strip()
        elif lowered.startswith('out:'):
            in_scope, value = False, value[4:].strip()
        elif lowered.startswith('in:'):
            value = value[3:].strip()

        if value:
            found.append(item(value, len(found), in_scope))

    return found


def parse_scope(text: str) -> List[ProviderScope]:
    """
    The scope items a file holds.

    Raises:
        InvalidValueError: Nothing could be read, or more than MAX_ITEMS.
    """

    body = text.strip()

    if not body:
        raise InvalidValueError('The scope is empty: list at least one asset', details={'field': 'scope'})

    if body[0] in '[{':
        try:
            found = from_json(json.loads(body))
        except ValueError as error:
            raise InvalidValueError(f'The scope file is not valid JSON: {error}', details={'field': 'scope'}) from error
    else:
        header = body.splitlines()[0].lower()
        found = from_csv(body) if ',' in header and any(name in header for name in ('identifier', 'asset', 'target')) else from_lines(body)

    if not found:
        raise InvalidValueError('No asset could be read from the scope', details={'field': 'scope'})

    if len(found) > MAX_ITEMS:
        raise InvalidValueError(f'A scope holds at most {MAX_ITEMS} assets', details={'field': 'scope', 'limit': MAX_ITEMS})

    return found
