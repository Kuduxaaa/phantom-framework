"""
Provider scope items as workspace scope entries.

Each item becomes one entry, kept as written in the note with the
provider's instructions. Network assets (`URL` items that are a host or
a URL, `WILDCARD`, `CIDR`, `IP_ADDRESS`, and Bugcrowd's `website`, `api` and
`network` targets) become host, url, wildcard,
cidr or ip entries; everything else (apps, source code, hardware,
`OTHER`) is recorded as `app` or `other`, which authorises no traffic.
Items not accepted for submissions are exclusions. Missing information
is never permission: an item whose bounty eligibility is not stated is
`unknown`, and a value Phantom cannot read as a destination becomes
`other`.
"""

from typing import Any, Dict, List

from app.core.bounty.types import ProviderScope
from app.core.exceptions import InvalidValueError
from app.core.scope_entries import detect_kind, entry_from


NETWORK_TYPES = {'URL', 'WILDCARD', 'CIDR', 'IP_ADDRESS', 'DOMAIN', 'WEBSITE', 'API', 'NETWORK'}

APP_TYPES = {'APPLE_STORE_APP_ID', 'GOOGLE_PLAY_APP_ID', 'OTHER_APK', 'OTHER_IPA', 'TESTFLIGHT', 'WINDOWS_APP_STORE_APP_ID', 'ANDROID', 'IOS'}


def entry_values(item: ProviderScope, provider: str) -> Dict[str, Any]:
    """
    The submitted form of the scope entry for one provider item.
    """

    note_parts = [f'{provider} {item.asset_type} #{item.provider_id}']

    if item.max_severity:
        note_parts.append(f'max severity {item.max_severity}')

    if item.instruction:
        note_parts.append(item.instruction.strip())

    values: Dict[str, Any] = {
        'value':       item.identifier,
        'effect':      'include' if item.in_scope else 'exclude',
        'eligibility': 'unknown' if item.bounty is None else 'eligible' if item.bounty else 'ineligible',
        'source':      f'import:{provider}',
        'note':        ' · '.join(note_parts)[:1000],
    }

    if item.asset_type.upper() in NETWORK_TYPES:
        candidates = [item.identifier.strip()]

        if '://' not in candidates[0] and '/' in candidates[0]:
            candidates.append(f'https://{candidates[0]}')

        for candidate in candidates:
            if detect_kind(candidate) == 'other':
                continue

            try:
                entry_from({**values, 'value': candidate})
            except InvalidValueError:
                continue

            values['value'] = candidate

            return values

    values['kind'] = 'app' if item.asset_type.upper() in APP_TYPES else 'other'

    return values


def entries_of(items: List[ProviderScope], provider: str) -> List[Dict[str, Any]]:
    """
    Entry forms for every item with an identifier, in the provider's
    order.
    """

    return [entry_values(item, provider) for item in items if item.identifier]
