"""
Turning an access-check row into a finding.

The finding is for one account that got the owner's data: its title and
impact are written from facts only — the account's name and role, the
method and the path — never guessed. The owner's request and the
account's request are linked as evidence, exactly like a finding started
from a request or a comparison.
"""

from typing import Dict, List, Optional, Tuple

from app.core.access.judge import SIGNED_OUT
from app.models import AccessRow


def leaked_to(row: AccessRow, trusted: List[str], account: Optional[str]) -> Optional[str]:
    """
    The account key a finding is about: the one asked for, else the first
    that got the owner's data and is allowed to be reported.
    """

    cells = row.cells or {}
    allowed = set(trusted)

    if account is not None:
        return account if cells.get(account, {}).get('verdict') == 'same' else None

    for key, cell in cells.items():
        if key != row.owner and key not in allowed and cell.get('verdict') == 'same':
            return key

    return None


def wording(row: AccessRow, account_name: str, account_role: Optional[str], signed_out: bool) -> Tuple[str, str]:
    """
    (title, description) from facts.
    """

    who = 'An unauthenticated client' if signed_out else f'The account "{account_name}"' + (f' ({account_role})' if account_role else '')
    facts = row.facts or {}
    noun = 'change data through' if facts.get('unsafe') else 'read'
    subject = 'another account\'s data' if facts.get('specific') else 'a protected response'

    if facts.get('personal'):
        subject = 'another account\'s personal data'

    title = f'Broken access control: {who[0].lower()}{who[1:]} can {noun} {row.method} {row.path}'[:200]
    impact = (
        f'{who} received the same response as the account the request was captured with when sending '
        f'`{row.method} {row.path}`. The response carries {subject}, so the endpoint does not check who is asking. '
        f'Evidence: the owner\'s request and the request sent as {"signed out" if signed_out else account_name} are linked below.'
    )

    return title, impact
