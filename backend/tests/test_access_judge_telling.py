"""
A JSON access verdict must not call two accounts' answers the same just
because they share boilerplate: if a telling field (a balance, an SSN)
differs, each account saw its own data and nothing leaked. A real leak,
where the owner's telling values come back to another account, still
reads as the owner's data.
"""

import json

from app.core.access.content import Answer, read_content
from app.core.access.judge import compare


SHARED = {f'opt{index}': index for index in range(18)}


def content(obj: dict) -> object:
    body = json.dumps(obj).encode()
    return read_content(Answer(200, [('content-type', 'application/json')], body))


def test_a_differing_balance_is_isolation_not_a_leak() -> None:
    owner = content({**SHARED, 'balance': 1234.56})
    other = content({**SHARED, 'balance': 99999.01})
    assert compare(owner, other).verdict == 'different'


def test_a_differing_ssn_is_isolation_not_a_leak() -> None:
    owner = content({**SHARED, 'ssn': '111-11-1111'})
    other = content({**SHARED, 'ssn': '222-22-2222'})
    assert compare(owner, other).verdict == 'different'


def test_the_owners_data_coming_back_to_another_account_still_reads_as_same() -> None:
    owner = content({**SHARED, 'balance': 1234.56})
    leak = content({**SHARED, 'balance': 1234.56, 'extra': 'note'})
    verdict = compare(owner, leak).verdict
    assert verdict == 'same'


def test_an_object_with_no_telling_fields_still_compares_by_ratio() -> None:
    owner = content(dict(SHARED))
    other = content(dict(SHARED))
    assert compare(owner, other).verdict == 'same'


def test_compare_fails_closed_on_a_missing_content() -> None:
    owner = content({**SHARED, 'balance': 1234.56})
    assert compare(owner, None).verdict == 'failed'
    assert compare(None, owner).verdict == 'failed'
