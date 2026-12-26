"""
Whether the requests behind a claim of broken access control show it.

One account reading an address proves nothing by itself: the object may
be its own. The claim holds when the same request was answered to two
different sign-ins, or, for a missing check, to nobody signed in. This
looks only at the evidence, never at the wording of a finding.
"""

import re

from typing import Dict, Iterable, Optional, Set, Tuple

from app.core.access.credentials import credentials_of, sign_in_key
from app.models import ProxyFlow


ACCESS_CWES = frozenset({'284', '285', '566', '639', '862', '863'})

MISSING_CHECK = '862'

ACCESS_TITLE = re.compile(r'\b(idor|bola|bfla|insecure direct object|broken (object[- ]level |function[- ]level )?(access control|authori[sz]ation))\b', re.I)

UNPROVEN = (
    'Saved as tentative: no linked request was answered to two different accounts, so the evidence does not show one account reaching what belongs to another. '
    'The object may be its own. Say in the title and text that it is a possibility. To prove it, send the same request as the owner and as another account '
    '(access_check_run does both), link the two requests, then set the confidence.'
)


def cwe_number(cwe_id: Optional[str]) -> str:
    return (cwe_id or '').strip().upper().removeprefix('CWE').lstrip('-0')


def claims_access(cwe_id: Optional[str], title: Optional[str]) -> bool:
    """
    Whether a finding says that somebody reaches what is not theirs.
    """

    return cwe_number(cwe_id) in ACCESS_CWES or bool(ACCESS_TITLE.search(title or ''))


def shows_access(flows: Iterable[ProxyFlow], cwe_id: Optional[str]) -> bool:
    """
    Whether one of the requests was answered to two sign-ins, signed out
    being one of them; for a missing check, to nobody signed in.
    """

    answered: Dict[Tuple[str, str, int, str, str], Set[str]] = {}

    for flow in flows:
        if flow.status_code is None or not 200 <= flow.status_code < 300:
            continue

        key = sign_in_key(credentials_of([tuple(pair) for pair in flow.request_headers or []]))
        place = (flow.method, flow.host, flow.port, flow.path, flow.query or '')
        answered.setdefault(place, set()).add(key[0] if key else '')

    missing = cwe_number(cwe_id) == MISSING_CHECK

    return any(len(who) > 1 or (missing and '' in who) for who in answered.values())
