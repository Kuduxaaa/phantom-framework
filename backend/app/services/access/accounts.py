"""
The accounts an access check sends as.

Signed out is always one of them; the rest are the vault's saved test
accounts (session profiles). An account is listed by key, name and role,
never with its values, and warned about when its answers cannot be
trusted on their own: signed out, an account that holds no sign-in, or
one the user marked as allowed to see everything.
"""

from typing import Dict, List, Optional, Tuple

from app.core.sessions.profile import ProfileValues
from app.models import SessionProfile
from app.services.session_profile_service import SessionProfileService


SIGNED_OUT = 'signed_out'


def key_of(profile_id: int) -> str:
    """
    The account key of a saved profile.
    """

    return f'p{profile_id}'


def profile_id_of(key: str) -> Optional[int]:
    """
    The profile id a `p…` key names, or None for signed out.
    """

    return int(key[1:]) if key.startswith('p') and key[1:].isdigit() else None


def signed_out_account() -> Dict[str, object]:
    """
    The signed-out account, always included.
    """

    return {'key': SIGNED_OUT, 'profile_id': None, 'name': 'Signed out', 'role': None, 'warning': 'signed_out'}


def account_of(profile: SessionProfile, trusted: List[str]) -> Dict[str, object]:
    """
    One saved account as it is kept on a check.
    """

    key = key_of(profile.id)

    return {
        'key':        key,
        'profile_id': profile.id,
        'name':       profile.name,
        'role':       profile.role,
        'warning':    'got_everything' if key in trusted else None,
    }


async def accounts_and_values(
    service:     SessionProfileService,
    vault_id:    int,
    profile_ids: Optional[List[int]],
    trusted:     List[str],
) -> Tuple[List[Dict[str, object]], Dict[str, ProfileValues]]:
    """
    The accounts a check sends as, and the decrypted values by key.

    Args:
        service: Session-profile service.
        vault_id: Owning vault.
        profile_ids: Chosen profiles, or None for every saved one.
        trusted: Account keys allowed to see everything.

    Returns:
        (accounts signed-out first, values by key).
    """

    rows = await service.owned_all(vault_id)
    chosen = set(profile_ids) if profile_ids is not None else {row.id for row in rows}
    accounts: List[Dict[str, object]] = [signed_out_account()]
    values: Dict[str, ProfileValues] = {}

    for row in rows:
        if row.id in chosen:
            accounts.append(account_of(row, trusted))
            values[key_of(row.id)] = await service.values(vault_id, row.id)

    return accounts, values
