"""
Domain registration from RDAP, the registries' own record.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from app.core.recon.checks import Check


EVENTS = {'registration': 'registered', 'expiration': 'expires', 'last changed': 'changed'}

SOON = 30


def rdap_url(domain: str) -> str:
    return f'https://rdap.org/domain/{quote(domain)}'


def registrar(entities: List[Any]) -> Optional[str]:
    for entity in entities:
        if isinstance(entity, dict) and 'registrar' in (entity.get('roles') or []):
            card = entity.get('vcardArray') or [None, []]

            for item in card[1] if len(card) > 1 else []:
                if isinstance(item, list) and len(item) > 3 and item[0] == 'fn':
                    return str(item[3])[:200]

            return str(entity.get('handle') or '')[:200] or None

    return None


def read_registration(data: Any) -> Dict[str, Any]:
    """
    Registrar, dates, name servers and states; people are left out.
    """

    if not isinstance(data, dict) or data.get('objectClassName') != 'domain':
        raise ValueError('the answer is not a domain record')

    found: Dict[str, Any] = {
        'domain':      str(data.get('ldhName') or '').lower(),
        'registrar':   registrar(data.get('entities') or []),
        'statuses':    [str(item) for item in data.get('status') or []][:20],
        'nameservers': sorted({str(item.get('ldhName') or '').lower().rstrip('.') for item in data.get('nameservers') or [] if isinstance(item, dict)} - {''})[:20],
        'registered':  None, 'expires': None, 'changed': None,
    }

    for event in data.get('events') or []:
        name = EVENTS.get(str(event.get('eventAction'))) if isinstance(event, dict) else None

        if name:
            found[name] = event.get('eventDate')

    return found


def registration_checks(found: Dict[str, Any], now: Optional[datetime] = None) -> List[Check]:
    try:
        expires = datetime.fromisoformat(str(found.get('expires')).replace('Z', '+00:00'))

    except ValueError:
        return []

    expires = expires if expires.tzinfo else expires.replace(tzinfo=timezone.utc)
    days = (expires - (now or datetime.now(timezone.utc))).days

    if days < 0:
        return [Check('registration.expiry', 'The registration has expired', 'bad', f'It ended on {expires.date()}.', 'medium', fix='Renew the domain before somebody else registers it.')]

    if days <= SOON:
        return [Check('registration.expiry', f'The registration ends in {days} days', 'warn', f'It ends on {expires.date()}; many registrars renew by themselves.', 'low', fix='Check that automatic renewal is on.')]

    return []
