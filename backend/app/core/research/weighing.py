"""
What a proof shows once its requests were sent, and what it leaves open.

A proof is an experiment: a request, a control that differs in what the
claim is about, and checks only the request may pass. It fails when
something else explains the difference just as well. Some of those
explanations can be ruled out here, and end the proof. Others only a
reader can judge; they become caveats, which the second look has to
settle and the finding keeps.

Everything here is decided from the exchanges alone, never by a model.
"""

import json
import re

from dataclasses import dataclass, field
from html import escape
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, unquote, unquote_plus, urlencode, urljoin, urlsplit

from app.core.research.functions import Request
from app.core.research.proof import MAX_REGEX_BODY, Expect, answer_of, holds, passed_checks, passes
from app.core.research.rivals import Tried, slots


TURNED_AWAY = frozenset({429, 502, 503, 504})
"""
Statuses that say the application did not deal with the request at all.
"""

REFUSED = frozenset({401, 403})
"""
Statuses a control may well end with: being refused is an answer.
"""

TIMING_GAP = 0.25
"""
Seconds a delay must stand clear of the control at the least.
"""

TIMED = re.compile(r'\bduration\b')

MARKUP = re.compile(r'[<"]')

RENDERED = ('html', 'xml', 'svg')

TAG = re.compile(r'<[a-zA-Z!/]')

TEXT_ONLY = re.compile(r'(?is)<(textarea|title|noscript|xmp|template)\b[^>]*>(?:(?!</\1).)*$')

MASKED = re.compile(r'\W{0,12}(?:value\W{1,8})?[*\u2022\u25cf\u00b7]{3}')

WORDS = re.compile(r'\d+(?:\.\d+)?|[^\W\d]+')


@dataclass(frozen=True)
class Exchange:
    """
    One request of a proof and what came of it.

    Attributes:
        request: The request as it was sent, placeholders filled in.
        flow: The recorded answer.
        steps: The answers of the steps that ran before it.
        setup: The requests of those steps, as they were sent.
        heard: Callbacks that arrived for this request, by token.
    """

    request: Request
    flow:    Any
    steps:   Tuple[Any, ...] = ()
    setup:   Tuple[Request, ...] = ()
    heard:   Dict[str, int] = field(default_factory=dict)

    def interactions(self, token: str) -> range:
        """
        The callbacks of this request alone, as a callback check counts
        them in the store.
        """

        return range(self.heard.get(token, 0))


@dataclass(frozen=True)
class Proving:
    """
    A proof after Phantom repeated it.

    Attributes:
        problem: Why it does not hold, for the model; None when it does.
        caveats: What it leaves open although it holds.
        tried: Other explanations Phantom put to a test.
    """

    repeats:  Tuple[Exchange, ...]
    controls: Tuple[Exchange, ...]
    problem:  Optional[str] = None
    caveats:  Tuple[str, ...] = ()
    tried:    Tuple[Tried, ...] = ()

    @property
    def exchanges(self) -> Tuple[Exchange, ...]:
        return self.repeats + self.controls

    @property
    def flow_ids(self) -> List[int]:
        return [item.flow.id for item in self.exchanges]


def unanswered(flow: Any) -> bool:
    """
    Whether the application did not deal with the request, so that its
    answer says nothing about the application.
    """

    return bool(flow.error) or not flow.status_code or flow.status_code in TURNED_AWAY


async def control_problem(expect: Sequence[Expect], first: Exchange, control: Exchange) -> Optional[str]:
    """
    Why a control does not serve, if it does not.
    """

    flow = control.flow

    if flow.error or not flow.status_code:
        return 'The control got no answer, so it shows nothing'

    if flow.status_code in TURNED_AWAY and flow.status_code != first.flow.status_code:
        return f'The control was turned away with {flow.status_code}, which says nothing about the claim. Wait, or send less, and try again'

    if await passes(expect, flow, control):
        return f'The control passed the same checks: {"; ".join(await passed_checks(expect, flow, control))}. Change the control so it differs in what the claim is about, so it does not pass them.'

    return None


async def telling(expect: Sequence[Expect], controls: Sequence[Exchange]) -> List[Expect]:
    """
    The checks that tell the request from its controls: those no control
    passes. Empty when it takes several checks together.
    """

    return [check for check in expect if not any([await holds(check, item.flow, item) for item in controls])]


def timed(check: Expect) -> bool:
    return check.type == 'dsl' and any(TIMED.search(text) for text in check.dsl)


def timing_problem(checks: Sequence[Expect], repeats: Sequence[Exchange], controls: Sequence[Exchange]) -> Optional[str]:
    """
    Why a delay does not count: it is no larger than what the target's
    answers vary by on their own.
    """

    if not checks or not all(timed(check) for check in checks):
        return None

    took = [(item.flow.duration_ms or 0) / 1000 for item in repeats]
    usual = [(item.flow.duration_ms or 0) / 1000 for item in controls]
    gap = max(min(took) - max(usual), min(usual) - max(took))
    needed = max(TIMING_GAP, max(usual) - min(usual))

    if gap >= needed:
        return None

    return (
        f'The request took {min(took):.2f} to {max(took):.2f} s and the control {min(usual):.2f} to {max(usual):.2f} s, '
        f'which is too close to tell a delay from ordinary variation. Use a longer delay, at least {needed:.2f} s clear of the control'
    )


def sent_text(request: Request) -> str:
    """
    Everything a request carries, encoded and decoded, to look for text
    an answer may only be repeating.
    """

    parts = [request.url, *request.headers.values(), request.body or '']

    if request.body_json is not None:
        parts += [json.dumps(request.body_json), json.dumps(request.body_json, ensure_ascii=False), *strings(request.body_json)]

    if request.body_form is not None:
        parts += [urlencode(request.body_form), *request.body_form.values()]

    plain = '\n'.join(parts)

    return '\n'.join((plain, unquote(plain), unquote_plus(plain), unquote(unquote_plus(plain))))


def strings(value: Any) -> List[str]:
    if isinstance(value, dict):
        return [text for item in value.values() for text in strings(item)]

    if isinstance(value, list):
        return [text for item in value for text in strings(item)]

    return [str(value)]


def found_text(check: Expect, text: str) -> List[str]:
    """
    What a word or regex check found in a text; empty when it did not hold.
    """

    if check.type == 'word':
        return list(check.words) if all(word in text for word in check.words) else []

    matches = [re.search(pattern, text[:MAX_REGEX_BODY], re.MULTILINE) for pattern in check.regex]

    return [match.group(0) for match in matches if match is not None]


def header_of(exchange: Exchange, name: str) -> str:
    return next((value for key, value in exchange.flow.response_headers if key.lower() == name), '')


def repeated_text(check: Expect, exchange: Exchange, carried: str) -> bool:
    """
    Whether a check only found, in the body, text that was sent. Markup
    that comes back as markup in a page is left out: there the repetition
    is the weakness.
    """

    if check.negative or check.type not in ('word', 'regex') or check.part == 'header':
        return False

    found = found_text(check, answer_of(exchange.flow)['body'])
    kind = (header_of(exchange, 'content-type') or 'text/html').lower()

    if any(name in kind for name in RENDERED) and any(MARKUP.search(text) for text in found):
        return False

    return bool(found) and all(text in carried for text in found)


def idle_header(check: Expect, exchange: Exchange) -> Optional[str]:
    """
    Why text that came back in a header has no effect there, if it is one
    of the two headers whose effect can be read off: a redirect that stays
    on the site, and an origin that is allowed without credentials.
    """

    if check.negative or check.type not in ('word', 'regex') or check.part == 'body':
        return None

    place, origin = header_of(exchange, 'location'), header_of(exchange, 'access-control-allow-origin')
    home = urlsplit(exchange.request.url)

    if place and found_text(check, place) and urlsplit(urljoin(exchange.request.url, place)).netloc == home.netloc:
        return f'The redirect stays on {home.netloc}: the text the check found is only a part of the address there.'

    if origin and found_text(check, origin) and header_of(exchange, 'access-control-allow-credentials').lower() != 'true':
        return 'The origin is allowed without credentials, so a browser does not share what a signed-in visitor would see.'

    return None


def inert_markup(check: Expect, exchange: Exchange, carried: str) -> Optional[str]:
    """
    Why markup that came back is only text where it stands, if it is.
    """

    if check.negative or check.type not in ('word', 'regex') or check.part == 'header':
        return None

    body = answer_of(exchange.flow)['body']
    found = [text for text in found_text(check, body) if TAG.search(text) and text in carried]

    if not found:
        return None

    kind = header_of(exchange, 'content-type').lower()

    if kind and not any(name in kind for name in RENDERED):
        return f'The markup came back in an answer of type {kind.split(";")[0]}, which a browser does not render'

    if header_of(exchange, 'content-disposition').lower().startswith('attachment'):
        return 'The markup came back in a file that is downloaded and not shown'

    for text in found:
        for match in re.finditer(re.escape(text), body):
            before = body[:match.start()]
            tag = before[before.rfind('<'):]

            if not (TEXT_ONLY.search(before) or before.rfind('<!--') > before.rfind('-->') or ('>' not in tag and tag.count('"') % 2 and '"' not in text)):
                return None

    return 'Everywhere the markup came back it stands where markup is only text: in a text field, a title, a comment or an attribute. Show that it gets out of there'


def copied(check: Expect, exchange: Exchange) -> bool:
    """
    Whether text a check found only stands inside a longer copy of what
    was sent, so that the payload was repeated and not run.
    """

    body = answer_of(exchange.flow)['body']
    found = found_text(check, body)

    for slot in slots(exchange.request):
        rest = body

        for copy in {slot.value, escape(slot.value), escape(slot.value, quote=False), json.dumps(slot.value)[1:-1], json.dumps(slot.value, ensure_ascii=False)[1:-1]}:
            rest = rest.replace(copy, '')

        if found and rest != body and all(text in slot.value and text != slot.value.strip() and text not in rest for text in found):
            return True

    return False


def masked(check: Expect, exchange: Exchange) -> bool:
    """
    Whether a check found the name of a value that is itself hidden.
    """

    if check.negative or check.type not in ('word', 'regex') or check.part == 'header':
        return False

    body = answer_of(exchange.flow)['body']
    places = [body[match.end():match.end() + 40] for text in found_text(check, body) for match in re.finditer(re.escape(text), body)]

    return bool(places) and all(MASKED.match(place) for place in places)


def idle_problem(checks: Sequence[Expect], first: Exchange, controls: Sequence[Exchange]) -> Optional[str]:
    """
    Why what the checks found has no effect, when that can be read off the
    answer. A status counts only when the controls were refused.
    """

    if not any(item.flow.status_code in REFUSED for item in controls):
        checks = [check for check in checks if check.type != 'status']

    if not checks:
        return None

    carried = sent_text(first.request)

    if all((reasons := [inert_markup(check, first, carried) for check in checks])) and reasons:
        return reasons[0]

    if all(repeated_text(check, first, carried) and copied(check, first) for check in checks):
        return 'The text the checks look for only came back inside a copy of what was sent, so the payload was repeated and not run'

    if all(masked(check, first) for check in checks):
        return 'The answer names the value and hides it. Show the value itself, or something it opens'

    if all(idle_header(check, first) is not None and all(text in carried for text in found_text(check, '\n'.join(value for _name, value in first.flow.response_headers))) for check in checks):
        return idle_header(checks[0], first)

    return None


def shape(text: str) -> str:
    """
    A text with its words and numbers made alike, so that a payload that
    asks for no delay looks like the one that asks for a long one.
    """

    return WORDS.sub(lambda match: '0' if match.group(0)[0].isdigit() else 'a', text)


def changed(names: str, left: Dict[str, Any], right: Dict[str, Any]) -> List[str]:
    """
    The fields two requests differ in. A field swapped for another counts
    once.
    """

    both = [name for name in left if name in right and left[name] != right[name]]
    gone, new = [name for name in left if name not in right], [name for name in right if name not in left]
    swapped = gone if len(gone) >= len(new) else new

    return [f'{names} {name}' for name in both + swapped]


def fields_of(request: Request) -> Dict[str, Any]:
    if request.body is not None:
        return {'text': request.body}

    return dict(request.body_json or request.body_form or {})


def differences(request: Request, control: Request) -> List[str]:
    """
    What a control changes compared with its request.
    """

    left, right = urlsplit(request.url), urlsplit(control.url)
    found = [name for name, differs in (
        ('the method', request.method != control.method), ('the host', left.netloc != right.netloc), ('the path', left.path != right.path), ('the account', request.account != control.account),
    ) if differs]

    return [
        *found,
        *changed('parameter', dict(parse_qsl(left.query, keep_blank_values=True)), dict(parse_qsl(right.query, keep_blank_values=True))),
        *changed('header', {name.lower(): value for name, value in request.headers.items()}, {name.lower(): value for name, value in control.headers.items()}),
        *changed('body field', fields_of(request), fields_of(control)),
    ]


def caveats(request: Request, control: Request, checks: Sequence[Expect], repeats: Sequence[Exchange], controls: Sequence[Exchange], tried: Sequence[Tried] = ()) -> Tuple[str, ...]:
    """
    What a proof that holds still leaves open.

    Args:
        request: The request as the proof has it, placeholders and all:
            a fresh token in each repeat is no difference.
        control: The control likewise.
        checks: Those that tell the two apart.
        tried: Other explanations that were put to a test. What one of
            them ruled out is not open any more.
    """

    found: List[str] = [item.rival.means for item in tried if item.held]
    settled = {item.rival.kind for item in tried if item.held is False}
    first, other = repeats[0], controls[0]
    changes = differences(request, control)
    statuses: Set[int] = {item.flow.status_code for item in controls}
    earlier = '\n'.join(sent_text(step) for step in first.setup)

    if checks and all(repeated_text(check, first, sent_text(first.request)) for check in checks):
        found.append('The text the checks look for was in the request itself, so an application that only repeats its input would pass too. It does not show that anything ran or was read.')

    elif checks and all(repeated_text(check, first, earlier) for check in checks):
        found.append('The text the checks look for was sent in an earlier step. That it comes back does not show the step had its effect: a refusal can repeat it too.')

    found += dict.fromkeys(reason for check in checks if (reason := idle_header(check, first)) is not None)

    if checks and not settled & {'no-delay', 'plain-text'} and all(timed(check) for check in checks) and shape(sent_text(request)) != shape(sent_text(control)):
        found.append('The control leaves the payload out instead of asking it for no delay, so any unusual input may be what is slow. The same payload with a delay of 0 would tell.')

    if checks and 'bare-address' not in settled and all(check.type == 'callback' for check in checks) and not any(check.callback in sent_text(other.request) for check in checks):
        found.append('The control does not carry the callback address, so anything that visits addresses it is given would pass. It shows that the target called, not which part of the request made it.')

    if changes == ['the account'] and control.account == 'none':
        found.append('The control is sent as nobody. That shows a sign-in is needed, not that the answer belongs to someone else.')

    if len(changes) > 1:
        found.append(f'The control differs from the request in more than one thing ({", ".join(changes[:6])}), so any of them may be what made the difference.')

    if first.flow.status_code < 400 and all(status >= 400 and status not in REFUSED for status in statuses):
        found.append(f'The control ended in an error ({", ".join(str(status) for status in sorted(statuses))}). That shows the checks can fail, not that a legitimate request is answered differently.')

    return tuple(found)
