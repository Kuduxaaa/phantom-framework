"""
The ordinary explanations of a proof, each put to a test of its own.

A proof that repeats shows that its request makes the difference, not
why. Often something duller explains it: any unusual text is slow, every
address gives that page, the search box simply works out sums. Such an
explanation says what a slightly different request would do, so Phantom
sends that request and sees.

Nothing here knows the claim. A rival follows from what the proof sends
and looks for, and is only tried where its answer can be read without
knowing the application.
"""

import json
import random
import re
import string

from dataclasses import dataclass
from html import escape
from typing import Any, Callable, Iterator, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit, urlunsplit

from app.core.research.functions import SAFE_METHODS, Request
from app.core.research.proof import Expect


MOST = 3
"""
Rivals tried for one proof at the most.
"""

LONG = 20
"""
Characters from which the length alone may be what takes time.
"""

DELAYING = re.compile(r'(?i)(sleep|delay|benchmark|timeout|receive_message|\bping\b)([^\d]{0,24})([\d][\d:.]*)')

SUM = re.compile(r'\d+\s*[*+-]\s*\d+')

BRACES = re.compile(r'[{}$<>%#@\[\]=]+')

CLIMBING = re.compile(r'\.{2,}[;/\\]+')

ALWAYS_TRUE = re.compile(r'(?<![\w.])(\d+)(\W{0,3}=\W{0,3})\1(?![\w.])')

ADDRESS = re.compile(r'https?://[^\s"\'<>;|&`)]+')

NUMBER = re.compile(r'[2-9]|\d{2,18}')

UUID = re.compile(r'(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}')

EMAIL = re.compile(r'[^\s@]+@([^\s@]+\.[^\s@]+)')

CACHED = re.compile(r'(?i)cache|\bhit\b')

PAYLOAD = re.compile(r'[<>\'"{}$;|`]|\.\.|://')

NO_RECORD = frozenset({
    'page', 'limit', 'size', 'count', 'per_page', 'offset', 'year', 'width', 'height', 'qty', 'quantity', 'amount', 'price', 'total', 'port', 'version', 'sort', 'order', 'column', 'depth',
})
"""
Names whose numbers name no record.
"""


@dataclass(frozen=True)
class Slot:
    """
    One value a request carries, and how to send another in its place.
    """

    place: str
    name:  str
    value: str
    put:   Callable[[str], Request]


@dataclass(frozen=True)
class Rival:
    """
    One explanation and the request that tells it from the claim.

    Attributes:
        kind: Machine name.
        asks: What the request finds out, for the user and the reviewer.
        request: What is sent.
        holds_if: Whether passing the proof's checks speaks for the rival;
            False when failing them does.
        means: What is then wrong with the proof.
        ends: Whether that ends the proof, or only leaves it open.
        filtered: Whether being refused may come from a filter, and so
            says nothing.
    """

    kind:     str
    asks:     str
    request:  Request
    means:    str
    holds_if: bool = True
    ends:     bool = True
    filtered: bool = False


@dataclass(frozen=True)
class Tried:
    """
    A rival that was sent.

    Attributes:
        exchange: The request and its answer.
        passed: Whether the answer passed the checks of the proof.
        held: Whether the rival explains the proof; None when its answer
            says nothing.
    """

    rival:    Rival
    exchange: Any
    passed:   bool
    held:     Optional[bool]


def slots(request: Request) -> Iterator[Slot]:
    """
    Every value a request carries: the last part of its path, its
    parameters, headers and the fields of its body.
    """

    parts = urlsplit(request.url)
    folder, _, last = parts.path.rstrip('/').rpartition('/')

    if last:
        yield Slot('path', '', last, lambda text: request.model_copy(update={'url': urlunsplit(parts._replace(path=f'{folder}/{quote(text)}'))}))

    pairs = parse_qsl(parts.query, keep_blank_values=True)

    for index, (name, value) in enumerate(pairs):
        def in_query(text: str, index: int = index, name: str = name) -> Request:
            changed = [*pairs[:index], (name, text), *pairs[index + 1:]]

            return request.model_copy(update={'url': urlunsplit(parts._replace(query=urlencode(changed, quote_via=quote)))})

        yield Slot('query', name, value, in_query)

    for name, value in request.headers.items():
        yield Slot('header', name, value, lambda text, name=name: request.model_copy(update={'headers': {**request.headers, name: text}}))

    if request.body is not None:
        yield Slot('text', '', request.body, lambda text: request.model_copy(update={'body': text}))

    elif request.body_json is not None:
        for path, value in leaves(request.body_json):
            yield Slot('body', str(path[-1]), value, lambda text, path=path: request.model_copy(update={'body_json': replaced(request.body_json, path, text)}))

    elif request.body_form is not None:
        for name, value in request.body_form.items():
            yield Slot('body', name, value, lambda text, name=name: request.model_copy(update={'body_form': {**request.body_form, name: text}}))


def leaves(value: Any, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[Tuple[Any, ...], str]]:
    if isinstance(value, dict):
        for name, item in value.items():
            yield from leaves(item, (*path, name))

    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from leaves(item, (*path, index))

    elif path and value is not None and not isinstance(value, bool):
        yield path, str(value)


def replaced(value: Any, path: Tuple[Any, ...], text: str) -> Any:
    """
    A copy of a JSON value with one leaf changed; a number stays one.
    """

    if not path:
        return int(text) if isinstance(value, int) and text.isdigit() else text

    if isinstance(value, dict):
        return {name: replaced(item, path[1:], text) if name == path[0] else item for name, item in value.items()}

    return [replaced(item, path[1:], text) if index == path[0] else item for index, item in enumerate(value)]


def letters(count: int, pick: random.Random) -> str:
    return ''.join(pick.choices(string.ascii_lowercase, k=count))


def names_a_record(slot: Slot) -> bool:
    return slot.name.lower() not in NO_RECORD and any(kind.fullmatch(slot.value) for kind in (NUMBER, UUID, EMAIL))


def unknown(value: str, pick: random.Random) -> Optional[str]:
    """
    A value of the same kind that names nothing, for a value that looks
    like the name of a record.
    """

    if NUMBER.fullmatch(value):
        return str(pick.randint(70_000_000, 99_999_999))

    if UUID.fullmatch(value):
        return re.sub(r'[0-9a-fA-F]', lambda _: pick.choice('0123456789abcdef'), value)

    if found := EMAIL.fullmatch(value):
        return f'{letters(12, pick)}@{found.group(1)}'

    return None


def rivals(request: Request, control: Request, expect: Sequence[Expect], status: Optional[int] = None, most: int = MOST) -> List[Rival]:
    """
    What to try once a proof holds, the most telling first. The same proof
    always gives the same requests, so that what the user allowed is what
    is sent.

    Args:
        request: The request of the proof, placeholders filled in.
        control: Its control likewise.
        expect: The checks of the proof.
        status: What the request was answered with; None before it was
            sent, for everything that may be tried.
    """

    if request.method not in SAFE_METHODS | {'POST'}:
        return []

    pick = random.Random(request.model_dump_json())
    wanted = [check for check in expect if not check.negative]
    others = {(slot.place, slot.name): slot.value for slot in slots(control)}
    all_slots = list(slots(request))
    differing = [slot for slot in all_slots if others.get((slot.place, slot.name)) != slot.value]

    if any(check.type == 'dsl' and any('duration' in text for text in check.dsl) for check in wanted):
        found = delays(differing, pick)

    elif any(check.type == 'callback' for check in wanted):
        found = calls(differing)

    else:
        found = [*sums(differing), *climbs(differing), *conditions(differing, pick)]

        if status is None or status < 400:
            found += addresses(request, control, pick)
            found += headers(request, control)

        found += records(all_slots, differing, status, pick)

        if status is None or status < 400:
            found += strangers(request, control, differing, wanted)

    kept: List[Rival] = []

    for rival in found:
        if not any(same(rival.request, sent) for sent in (request, control, *(item.request for item in kept))):
            kept.append(rival)

    return kept[:most]


def same(left: Request, right: Request) -> bool:
    """
    Whether two requests are the same, however their address is encoded.
    """

    return unquote_plus(left.url) == unquote_plus(right.url) and left.model_dump(exclude={'url'}) == right.model_dump(exclude={'url'})


def delays(differing: Sequence[Slot], pick: random.Random) -> Iterator[Rival]:
    asked = [slot for slot in differing if DELAYING.search(slot.value)]

    for slot in asked[:1]:
        none = DELAYING.sub(lambda match: match.group(1) + match.group(2) + re.sub(r'\d+', '0', match.group(3)).replace('0.0', '0'), slot.value)

        yield Rival(
            'no-delay', 'Is the same payload slow when it asks for no delay?', slot.put(none),
            'The same payload asking for no delay was just as slow, so the delay does not come from running it. A filter, or anything unusual in this field, takes that long',
        )

    if not asked and differing:
        slot = max(differing, key=lambda item: len(item.value))

        if len(slot.value) >= LONG:
            yield Rival(
                'plain-text', 'Does plain text of the same length take as long?', slot.put(letters(len(slot.value), pick)),
                'Plain letters of the same length took as long, so the length is what takes time and not what the text says',
            )


def calls(differing: Sequence[Slot]) -> Iterator[Rival]:
    for slot in differing:
        address = ADDRESS.search(slot.value)

        if address is not None and address.group(0) != slot.value.strip():
            plain = f'<a>{escape(address.group(0))}</a>' if slot.value.lstrip().startswith('<?xml') or '<!DOCTYPE' in slot.value else address.group(0)

            yield Rival(
                'bare-address', 'Is the address visited when it stands there alone?', slot.put(plain),
                'The address was visited when it stood there alone, so the target visits any address it is given. The rest of the payload was not needed and may not have run',
            )


def sums(differing: Sequence[Slot]) -> Iterator[Rival]:
    for slot in differing:
        found = SUM.search(slot.value)

        if found is not None and BRACES.search(slot.value) and not DELAYING.search(slot.value) and BRACES.sub('', slot.value) != slot.value and len(BRACES.sub('', slot.value)) < 40:
            yield Rival(
                'bare-sum', 'Is the sum worked out without the syntax around it?', slot.put(BRACES.sub('', slot.value).strip()),
                'The sum was worked out without the template syntax as well, so the field calculates and no template needs to be involved',
            )


def climbs(differing: Sequence[Slot]) -> Iterator[Rival]:
    for slot in differing:
        if slot.place in ('query', 'body') and CLIMBING.search(slot.value):
            name = re.split(r'[/\\]', slot.value.rstrip('/\\'))[-1]

            if name and name != slot.value:
                yield Rival(
                    'name-alone', 'Does the file name alone give the same?', slot.put(name),
                    f'The name {name[:60]!r} alone gave the same, so the folders before it changed nothing and no file outside was reached',
                )


def conditions(differing: Sequence[Slot], pick: random.Random) -> Iterator[Rival]:
    for slot in differing:
        if ALWAYS_TRUE.search(slot.value):
            number = str(pick.randint(300, 900))

            yield Rival(
                'other-truth', 'Does another condition that is always true give the same?', slot.put(ALWAYS_TRUE.sub(lambda match: f'{number}{match.group(2)}{number}', slot.value)),
                'Another condition that is always true did not give the same answer, so the condition was not evaluated: the text itself made the difference', holds_if=False, filtered=True,
            )


def addresses(request: Request, control: Request, pick: random.Random) -> Iterator[Rival]:
    here, there = urlsplit(request.url), urlsplit(control.url)

    if request.method not in SAFE_METHODS or here.path == there.path or here.path in ('', '/'):
        return

    path = re.sub(r'[A-Za-z0-9_-]+', letters(12, pick), here.path, count=1)

    yield Rival(
        'unknown-address', 'Does an address that cannot exist give the same?', request.model_copy(update={'url': urlunsplit(here._replace(path=path))}),
        'An address that cannot exist gave the same, so this is what the site answers for any unknown address',
    )


def headers(request: Request, control: Request) -> Iterator[Rival]:
    others = {name.lower(): value for name, value in control.headers.items()}

    for name, value in request.headers.items():
        if name.lower() in others and others[name.lower()] != value and name.lower() != 'content-type':
            yield Rival(
                'without-header', f'Is the {name} header needed?', request.model_copy(update={'headers': {key: text for key, text in request.headers.items() if key != name}}),
                f'The answer was the same without the {name} header, so what the header says did not open anything. Only the value in the control was refused',
            )


def records(all_slots: Sequence[Slot], differing: Sequence[Slot], status: Optional[int], pick: random.Random) -> Iterator[Rival]:
    """
    A record that does not exist. An error is a common answer to any
    unknown number, so only an accepted request is compared; whether an
    e-mail address is known may well be told by an error.
    """

    if any(PAYLOAD.search(slot.value) for slot in differing if slot.place not in ('header', 'text')):
        return

    for slot in (*differing, *all_slots):
        if slot.place not in ('path', 'query', 'body') or not names_a_record(slot):
            continue

        other = unknown(slot.value, pick)

        if other is None or (status is not None and status >= 400 and '@' not in other):
            continue

        yield Rival(
            'unknown-record', 'Does a record that cannot exist give the same?', slot.put(other),
            f'With {slot.name or "the last part of the path"} set to one that cannot exist ({other}) the answer passed the same checks, so they do not show anything about the record the claim names',
        )

        return


def strangers(request: Request, control: Request, differing: Sequence[Slot], wanted: Sequence[Expect]) -> Iterator[Rival]:
    if request.account == 'none' or request.method not in SAFE_METHODS:
        return

    if any(check.part == 'header' for check in wanted):
        if any(CACHED.search(text) for check in wanted for text in (*check.words, *check.regex)):
            yield Rival(
                'kept-for-others', 'Does somebody else get the cached answer?', request.model_copy(update={'account': 'none'}),
                'Somebody who is not signed in did not get the cached answer, so the cache keeps it for the same visitor only', holds_if=False,
            )

        return

    asked = [slot for slot in differing if slot.place != 'path']

    if urlsplit(request.url).path == urlsplit(control.url).path and request.account == control.account and not any(names_a_record(slot) for slot in asked):
        return

    if any(slot.place == 'header' or PAYLOAD.search(slot.value) for slot in asked):
        return

    yield Rival(
        'nobody', 'Does somebody who is not signed in get the same?', request.model_copy(update={'account': 'none'}),
        'Somebody who is not signed in gets the same. Either it is public on purpose, or the problem is larger than the claim says.', ends=False,
    )


def showed(item: Tried) -> str:
    """
    What a tried rival showed, in a line.
    """

    if item.held is None:
        return 'the answer says nothing'

    return 'yes' if item.passed else 'no'


def may_follow(request: Request, steps: Sequence[Any]) -> bool:
    """
    Whether requests of Phantom's own may follow a proof. Not when a step
    changes data, whose state may allow one request only, and not when the
    proof changes data with values its steps capture: those are unknown
    when the user is asked, and what was allowed has to be what is sent.
    """

    return not steps or all(item.method in SAFE_METHODS for item in (request, *(step.request for step in steps)))


def listed(request: Request, control: Request, expect: Sequence[Expect], steps: Sequence[Any] = ()) -> List[str]:
    """
    What may be sent besides a proof that changes data, for the user who
    is asked to allow it.
    """

    if not may_follow(request, steps):
        return []

    return [f'{rival.request.method} {rival.request.url}' + (f' with {json.dumps(sent, ensure_ascii=False)[:1200]}' if (sent := rival.request.body or rival.request.body_json or rival.request.body_form) else '') for rival in rivals(request, control, expect, most=100)]
