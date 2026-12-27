"""
Verdicts of an access check.

`judge` compares one account's answer with the owner's:

- **refused**: a 4xx, a redirect to a sign-in page, a 200 that is a
  sign-in form, or a 200 whose body says the request was denied;
- **same**: the owner's data. Every field that names an object or a
  person agrees, and nearly all of what the answer says agrees too;
- **different**: an answer with other data, usually the account's own;
- **failed**: nothing to compare (a network error, a 5xx, 429).

`unstable` holds the facts that differ between two answers to the owner,
so a counter or an advertisement never counts for or against.

`row_state` then reads a whole row. The same data for somebody else is
only worth attention when it is not simply public and says whose it is:

| State | Meaning |
|---|---|
| `exposed` | An account got data that is the owner's |
| `open` | Personal data is served without signing in |
| `generic` | Accounts got the same answer, but nothing in it points to an owner |
| `unclear` | The owner's own answer could not be obtained, or nothing was answered |
| `protected` | Nobody else got it |
| `public` | Everybody gets it, signed out too |
| `expected` | Marked as fine by the user |
"""

import re

from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, Mapping, Optional
from urllib.parse import urlsplit

from app.core.access.content import Answer, Content, Fact
from app.core.assets.paths import is_identifier, segments
from app.core.redaction import is_sensitive_name


SIGNED_OUT = 'signed_out'

SAME_RATIO = 0.9

PAGE_RATIO = 0.7

QUIET_PAGE_RATIO = 0.95

STABLE_RATIO = 0.5

BINARY_TOLERANCE = 0.02

SIGN_IN_PATH = re.compile(r'(log[-_]?in|sign[-_]?in|\bsso\b|oauth|authorize|/auth\b|session/new|/account/begin)', re.I)

FRONT_PAGE = re.compile(r'^/(index\.\w+)?$', re.I)

DENIED = re.compile(
    r'access (is )?denied|permission denied|not authori[sz]ed|unauthori[sz]ed|unauthenticated|forbidden|(do not|don.t|does not|no) have (access|permission|the right)|'
    r'please (log|sign) in|(log ?in|sign ?in|authentication) (is )?required|must (be )?(log|sign)(ged)? ?in|session (has |is )?expired|insufficient (permission|privilege|scope)|'
    r'not allowed|invalid (or expired )?(token|session)|доступ запрещ|войдите|нет доступа|требуется (вход|авторизация)',
    re.I,
)

ERROR_KEYS = ('error', 'errors', 'err', 'fault', 'error_code', 'errorcode', 'error_message')

STATUS_KEYS = ('success', 'ok', 'status', 'code', 'statuscode', 'status_code', 'result')

BAD_VALUES = frozenset({'false', 'error', 'fail', 'failed', 'failure', 'denied', 'unauthorized', 'forbidden', '401', '403', '404'})

ADMIN_PATH = re.compile(r'(^|[/_.\-])(admin|administrator|manage|management|internal|staff|backoffice|superuser|root|debug|actuator)($|[/_.\-])', re.I)

STATE_ORDER = ('exposed', 'open', 'generic', 'waiting', 'unclear', 'protected', 'public', 'expected')

ALARMING = frozenset({'exposed', 'open'})


@dataclass(frozen=True)
class Judgement:
    """
    What one account's answer is, compared with the owner's.

    Attributes:
        verdict: `same`, `different`, `refused` or `failed`.
        reason: Stable code of why, see `docs/guides/access-check.md`.
        similarity: Share of the answer that agrees, 0 to 100, when both
            sides had content.
    """

    verdict:    str
    reason:     str
    similarity: Optional[int] = None


@dataclass(frozen=True)
class RowFacts:
    """
    What is known about a request before anybody else is asked.

    Attributes:
        specific: The owner's answer holds something that can tell whose
            data it is.
        personal: It holds personal or secret data; what a sign-in page
            prints is nobody's, and so is what the front page prints
            beside its sign-in form.
        signed_in: The captured request carried a sign-in.
        object_ref: The address names one object (an id).
        admin: The address looks like an administration page.
        url_token: The address itself carries a credential.
        unsafe: The request changes data.
    """

    specific:   bool
    personal:   bool
    signed_in:  bool
    object_ref: bool
    admin:      bool
    url_token:  bool
    unsafe:     bool


def redirects(status: Optional[int]) -> bool:
    """
    Whether a status sends the browser elsewhere.
    """

    return status in (301, 302, 303, 307, 308)


def to_sign_in(answer: Answer) -> bool:
    """
    Whether an answer redirects to a sign-in page.
    """

    target = urlsplit(answer.header('location') or '')

    return redirects(answer.status) and bool(SIGN_IN_PATH.search(f'{target.netloc}{target.path}'))


def usable(answer: Answer, content: Content) -> bool:
    """
    Whether an answer can stand for what the owner sees.
    """

    if answer.status is None or answer.status >= 400 or answer.status == 304 or to_sign_in(answer):
        return False

    return not says_denied(content, None)


def error_marks(data: Optional[Mapping[str, Any]]) -> FrozenSet[str]:
    """
    Top-level JSON fields that report a failure.
    """

    if not data:
        return frozenset()

    found = set()

    for key, value in data.items():
        name = str(key).lower()

        if name in ERROR_KEYS and value not in (None, '', 0, False, [], {}):
            found.add(name)

        elif name in STATUS_KEYS and str(value).lower() in BAD_VALUES:
            found.add(name)

    return frozenset(found)


def says_denied(content: Content, owner: Optional[Content]) -> bool:
    """
    Whether a successful answer is in fact a refusal: a JSON body that
    reports an error, or a short text that says so. What the owner's
    answer says as well does not count.
    """

    if content.kind == 'json':
        marks = error_marks(content.data) - (error_marks(owner.data) if owner is not None else frozenset())

        if not marks:
            return False

        return owner is not None or bool(DENIED.search(content.text))

    if content.kind in ('page', 'text'):
        return bool(DENIED.search(content.text)) and len(content.facts) <= 60 and (owner is None or not DENIED.search(owner.text))

    return False


def difference(first: Content, second: Content) -> FrozenSet[Fact]:
    """
    Facts of the owner's answer that changed between two of the owner's
    own answers; empty when the two are not the same page any more.
    """

    if first.kind != second.kind or not first.facts or not second.facts:
        return frozenset()

    changed = first.facts ^ second.facts

    if len(first.facts & second.facts) < STABLE_RATIO * max(len(first.facts), len(second.facts)):
        return frozenset()

    if first.kind == 'json':
        paths = {path for path, _value in changed}

        return frozenset(fact for fact in first.facts | second.facts if fact[0] in paths)

    return changed


def share(owner: FrozenSet[Fact], other: FrozenSet[Fact]) -> float:
    """
    How much of two answers agrees.
    """

    largest = max(len(owner), len(other))

    return len(owner & other) / largest if largest else 1.0


def compare(owner: Content, other: Content, unstable: FrozenSet[Fact] = frozenset()) -> Judgement:
    """
    Compare two successful answers.

    Args:
        owner: The owner's answer.
        other: Another account's answer.
        unstable: Facts that change between the owner's own answers.
    """

    if owner is None or other is None:
        return Judgement('failed', 'network')

    if owner.kind == 'empty' and other.kind == 'empty':
        return Judgement('same', 'exact', 100)

    if owner.kind != other.kind:
        return Judgement('different', 'other_type', 0)

    if owner.digest == other.digest:
        return Judgement('same', 'exact', 100)

    if owner.kind == 'binary':
        close = owner.size and abs(owner.size - other.size) <= owner.size * BINARY_TOLERANCE

        return Judgement('same', 'same_size') if close and owner.mime == other.mime and unstable else Judgement('different', 'other_data')

    ignored = {path for path, _value in unstable} if owner.kind == 'json' else set()

    def steady(facts: FrozenSet[Fact]) -> FrozenSet[Fact]:
        """
        Facts that do not change by themselves.
        """

        return frozenset(fact for fact in facts if fact not in unstable and fact[0] not in ignored)

    mine, theirs = steady(owner.facts), steady(other.facts)
    ratio = share(mine, theirs)
    percent = min(99, round(ratio * 100)) if mine != theirs else 100

    if any(other.identity.get(path) not in (None, value) for path, value in owner.identity.items() if path not in ignored):
        return Judgement('different', 'other_person', percent)

    if mine == theirs:
        return Judgement('same', 'exact', 100)

    if owner.kind == 'json':
        telling = steady(owner.telling)

        if telling:
            kept = len(telling & theirs) / len(telling)
            same = kept >= SAME_RATIO and ratio >= SAME_RATIO
        else:
            same = ratio >= SAME_RATIO

        return Judgement('same', 'similar', percent) if same else Judgement('different', 'other_data', percent)

    telling = steady(owner.telling)

    if len(telling) >= 3:
        kept = len(telling & theirs) / len(telling)
        same = kept >= SAME_RATIO and ratio >= PAGE_RATIO
    else:
        same = ratio >= QUIET_PAGE_RATIO

    return Judgement('same', 'similar', percent) if same else Judgement('different', 'other_data', percent)


def judge(owner_answer: Answer, owner: Content, answer: Answer, content: Content, unstable: FrozenSet[Fact] = frozenset()) -> Judgement:
    """
    What another account's answer is, compared with the owner's.

    Args:
        owner_answer: The owner's answer.
        owner: Its content.
        answer: The other account's answer.
        content: Its content.
        unstable: Facts that change between the owner's own answers.
    """

    status = answer.status

    if status is None:
        return Judgement('failed', 'network')

    if status == 429:
        return Judgement('failed', 'rate_limited')

    if status >= 500:
        return Judgement('failed', 'server_error')

    if status in (401, 407, 419, 440):
        return Judgement('refused', 'not_signed_in')

    if status in (404, 410):
        return Judgement('refused', 'not_found')

    if status >= 400:
        return Judgement('refused', 'status')

    if to_sign_in(answer) and not to_sign_in(owner_answer):
        return Judgement('refused', 'not_signed_in')

    if redirects(status) or redirects(owner_answer.status):
        if status == owner_answer.status and answer.header('location') == owner_answer.header('location'):
            return Judgement('same', 'exact')

        return Judgement('different', 'redirect')

    result = compare(owner, content, unstable)

    if result.verdict == 'same' and status == owner_answer.status:
        return result

    if content.login_form and not owner.login_form:
        return Judgement('refused', 'not_signed_in', result.similarity)

    if says_denied(content, owner):
        return Judgement('refused', 'says_denied', result.similarity)

    return Judgement('different', result.reason if result.verdict == 'different' else 'other_status', result.similarity)


def row_facts(method: str, path: str, query: Optional[str], owner: Content, signed_in: bool) -> RowFacts:
    """
    What a request and the owner's answer say about how much a leak
    would matter.
    """

    pairs = [part.partition('=') for part in (query or '').split('&') if part]

    return RowFacts(
        specific   = bool(owner.telling) or (owner.kind == 'binary' and owner.size > 0),
        personal   = owner.personal and not (owner.login_form and (SIGN_IN_PATH.search(path) or FRONT_PAGE.match(path))),
        signed_in  = signed_in,
        object_ref = any(is_identifier(part) for part in segments(path)) or any(is_identifier(value) for _name, _sep, value in pairs if value),
        admin      = bool(ADMIN_PATH.search(path)),
        url_token  = any(is_sensitive_name(name) and len(value) >= 8 for name, _sep, value in pairs),
        unsafe     = method.upper() not in ('GET', 'HEAD', 'OPTIONS'),
    )


def got_it(cells: Mapping[str, Mapping[str, Any]], owner: Optional[str], trusted: Iterable[str]) -> list:
    """
    Accounts, signed out aside, that got the owner's data and are neither
    the owner nor allowed to see everything.
    """

    allowed = set(trusted)

    return [key for key, cell in cells.items() if key not in (SIGNED_OUT, owner) and key not in allowed and cell.get('verdict') == 'same']


def owner_unknown(facts: Mapping[str, Any], cells: Mapping[str, Mapping[str, Any]], owner: Optional[str], trusted: Iterable[str]) -> bool:
    """
    Whether the one account that got the data may simply be the account
    the request was captured with: nobody was recognised as its owner.
    """

    return owner is None and bool(facts.get('signed_in')) and len(got_it(cells, owner, trusted)) == 1


def row_state(facts: Mapping[str, Any], cells: Mapping[str, Mapping[str, Any]], owner: Optional[str], trusted: Iterable[str], expected: bool, comparable: bool = True) -> str:
    """
    What a finished row means (see the module table).

    Args:
        facts: `RowFacts` as a mapping.
        cells: Account key -> cell with its `verdict`.
        owner: Key of the account the request was captured with.
        trusted: Accounts that are allowed to see everything.
        expected: The user marked this address as fine.
        comparable: The owner's own answer was obtained.
    """

    others = [cell.get('verdict') for key, cell in cells.items() if key != owner]

    if not comparable or not others or all(verdict == 'failed' for verdict in others):
        return 'unclear'

    signed_out = cells.get(SIGNED_OUT, {}).get('verdict') == 'same'
    accounts = got_it(cells, owner, trusted)
    telling = bool(facts.get('specific')) or bool(facts.get('unsafe'))

    if signed_out:
        if facts.get('signed_in') and (facts.get('personal') or (facts.get('unsafe') and not expected)):
            return 'expected' if expected else 'open'

        return 'public'

    if accounts:
        if expected:
            return 'expected'

        if owner_unknown(facts, cells, owner, trusted):
            return 'unclear'

        return 'exposed' if telling else 'generic'

    return 'protected'


def row_score(state: str, facts: Mapping[str, Any], cells: Mapping[str, Mapping[str, Any]], owner: Optional[str], trusted: Iterable[str]) -> int:
    """
    Order inside a state: changed data, personal data, one object's
    address, administration pages and exact matches come first.
    """

    if state not in ('exposed', 'open', 'generic'):
        return 0

    accounts = got_it(cells, owner, trusted)
    exact = any(cells[key].get('reason') == 'exact' for key in accounts)

    return 8 * bool(facts.get('unsafe')) + 4 * bool(facts.get('personal')) + 3 * bool(facts.get('admin')) + 2 * bool(facts.get('object_ref')) + exact - 6 * bool(facts.get('url_token'))


def row_change(before: Optional[str], after: str) -> Optional[str]:
    """
    What changed for a request since the previous run: `fixed`, `new`,
    `still`, or None when there is nothing to say.
    """

    if before is None or after in ('waiting', 'unclear'):
        return None

    if before in ALARMING:
        return 'still' if after in ALARMING else 'fixed' if after == 'protected' else None

    return 'new' if after in ALARMING and before != 'unclear' else None


def state_counts(states: Iterable[str]) -> Dict[str, int]:
    """
    How many rows are in each state.
    """

    counts = {state: 0 for state in STATE_ORDER}

    for state in states:
        counts[state] = counts.get(state, 0) + 1

    return counts
