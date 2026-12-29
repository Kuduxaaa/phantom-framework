"""
Whether an answer passes the checks of a proof, decided by the matchers
the signatures use and never by a model.

A proof holds when its request passes every check each time it is sent
and its control passes them not once. Checks are fixed words, status
codes, bounded regular expressions, response sizes and timing DSL: a
pattern written by a model is compiled, length-capped and checked for
catastrophic backtracking before it runs, so a target's page cannot
keep the workstation busy.
"""

import re

from typing import Any, Dict, List, Literal, Sequence

from pydantic import BaseModel, Field, model_validator

from app.core.signatures.expressions import ExpressionError, parse
from app.core.signatures.matchers import MatcherEngine


# A model's regex is bounded and compiled before it runs, so a page that
# answers with a crafted body cannot hang the workstation.
MAX_REGEX_LENGTH = 200
MAX_REGEX_PATTERN = 80

# Bounded body length a proof's regex is allowed to scan, so a large
# response cannot be used to slow the workstation down.
MAX_REGEX_BODY = 100_000

# ReDoS guard: a group with a quantifier inside, that itself has a
# quantifier, is the classic catastrophic-backtracking pattern.
# Character classes and escapes are stripped first so their quantifiers
# are not confused with group quantifiers.
_ESCAPE = re.compile(r'\\.')
_CHARCLASS = re.compile(r'\[(?:[^\]\\]|\\.)*\]')
_NESTED_QUANTIFIER = re.compile(r'\([^()]*[*+?{][^()]*\)[*+?{]')


def _is_safe_regex(pattern: str) -> bool:
    """
    Whether a regex pattern is safe from catastrophic backtracking.

    Rejects nested quantifiers like ``(a+)+``, ``(a*)*``, ``(a+)*`` and
    variants with character classes or alternation inside. This is a
    heuristic: it may reject some safe patterns, but it catches the worst
    cases a model could write to slow the workstation down.
    """

    stripped = _ESCAPE.sub('', pattern)
    stripped = _CHARCLASS.sub('X', stripped)
    stripped = stripped.replace('(?:', '(').replace('(?=', '(').replace('(?!', '(')

    return not _NESTED_QUANTIFIER.search(stripped)


class Expect(BaseModel):
    """
    One check on an answer.
    """

    type:     Literal['word', 'status', 'regex', 'size', 'dsl', 'callback'] = Field(description='word: the text is in the answer. status: the answer has one of the codes. regex: a bounded regular expression matches. size: the body length is one of these. dsl: a timing or comparison expression on the response metrics. callback: a callback URL was reached by the target.')
    part:     Literal['body', 'header', 'all'] = Field(default='body', description='Where a word or regex is looked for.')
    words:    List[str] = Field(default_factory=list, max_length=10, description='For word: exact text; all of it must be there.')
    status:   List[int] = Field(default_factory=list, max_length=10, description='For status: any of these codes.')
    regex:    List[str] = Field(default_factory=list, max_length=6, description='For regex: bounded patterns; any may match.')
    size:     List[int] = Field(default_factory=list, max_length=10, description='For size: any of these body lengths.')
    dsl:      List[str] = Field(default_factory=list, max_length=4, description='For dsl: expressions on response metrics (duration, status_code, content_length). All must hold.')
    callback: str = Field(default='', max_length=200, description='For callback: the token returned by callback_create. The check holds when the target reached it.')
    negative: bool = Field(default=False, description='Turn the check around.')

    @model_validator(mode='after')
    def filled(self) -> 'Expect':
        if self.type == 'word' and not (self.words and all(word.strip() and len(word) <= 500 for word in self.words)):
            raise ValueError('a word check needs its words')

        if self.type == 'status' and not self.status:
            raise ValueError('a status check needs its codes')

        if self.type == 'regex':
            if not self.regex:
                raise ValueError('a regex check needs its patterns')

            for pattern in self.regex:
                if len(pattern) > MAX_REGEX_PATTERN:
                    raise ValueError(f'a regex pattern is longer than {MAX_REGEX_PATTERN} characters')

                try:
                    re.compile(pattern)
                except re.error as error:
                    raise ValueError(f'a regex pattern does not compile: {error}') from error

                if not _is_safe_regex(pattern):
                    raise ValueError('a regex pattern has nested quantifiers that could cause catastrophic backtracking')

        if self.type == 'size' and not self.size:
            raise ValueError('a size check needs its lengths')

        if self.type == 'dsl':
            if not self.dsl:
                raise ValueError('a dsl check needs its expressions')

            for expression in self.dsl:
                if len(expression) > MAX_REGEX_LENGTH:
                    raise ValueError(f'a dsl expression is longer than {MAX_REGEX_LENGTH} characters')

                # An expression that cannot be read never holds, and its
                # negation always does: neither says anything of an answer.
                try:
                    parse(expression)
                except ExpressionError as error:
                    raise ValueError(f'the dsl expression {expression!r} cannot be read: {error}') from error

        if self.type == 'callback' and not self.callback:
            raise ValueError('a callback check needs its token')

        return self


def answer_of(flow: Any) -> Dict[str, Any]:
    """
    A recorded exchange as the matchers read it, with timing.
    """

    body = flow.response_body
    headers: Dict[str, str] = {}

    for name, value in flow.response_headers:
        headers[name] = f'{headers[name]}\n{value}' if name in headers else value

    body_text = body.content if body is not None and body.encoding == 'utf-8' else ''

    return {
        'status_code': flow.status_code or 0,
        'headers':     headers,
        'body':        body_text,
        # A length may be counted in characters, in bytes, or as it came
        # over the wire; the model is shown the last, so all are known.
        'sizes':       {len(body_text), len(body_text.encode('utf-8', 'replace')), getattr(body, 'size', None) or 0},
        'elapsed':     (flow.duration_ms or 0) / 1000.0,
    }


async def passes(expect: Sequence[Expect], flow: Any, oob: Any = None, before: int = 0) -> bool:
    """
    Whether an answer passes every check; no answer passes none.

    Callback checks read the out-of-band store, so they need `oob`. A
    callback check holds when the target reached the token's URL. `before`
    is the interaction count at the time the request was sent: only
    interactions that arrived after it count, so a control request that
    does not trigger a callback cannot pass the same check.
    """

    if not expect or flow.error or not flow.status_code:
        return False

    response = answer_of(flow)

    for check in expect:
        if not await _check_one(check, response, oob, before):
            return False

    return True


async def failed_checks(expect: Sequence[Expect], flow: Any, oob: Any = None, before: int = 0) -> List[str]:
    """
    A human-readable line for each check that did not hold, so the model
    knows what to fix. Empty when every check passed (or the answer is
    empty, which fails every check).
    """

    if not expect or flow.error or not flow.status_code:
        return ['the answer is empty or errored']

    response = answer_of(flow)
    lines: List[str] = []

    for check in expect:
        if not await _check_one(check, response, oob, before):
            lines.append(_describe_check(check, response))

    return lines


async def passed_checks(expect: Sequence[Expect], flow: Any, oob: Any = None, before: int = 0) -> List[str]:
    """
    A human-readable line for each check that held, so the model knows
    which checks the control passed — and which to fix. Mirrors
    failed_checks() in the affirmative.
    """

    if not expect or flow.error or not flow.status_code:
        return ['the answer is empty or errored']

    response = answer_of(flow)
    lines: List[str] = []

    for check in expect:
        if await _check_one(check, response, oob, before):
            lines.append(_describe_check_held(check))

    return lines


async def holds(check: Expect, flow: Any, oob: Any = None) -> bool:
    """
    Whether one check holds for an answer; none does for no answer.
    """

    return not flow.error and bool(flow.status_code) and await _check_one(check, answer_of(flow), oob)


async def check_matrix(expect: Sequence[Expect], exchanges: Sequence[Any]) -> List[Dict[str, Any]]:
    """
    For each check, whether it held for each exchange of a proof. The
    CHECK model sees which checks discriminate the request from the
    control at a glance, callback checks included: each exchange knows
    the callbacks that arrived for it.
    """

    return [{'check': _describe_check_neutral(check), 'held': [await holds(check, item.flow, item) for item in exchanges]} for check in expect]


def _describe_check(check: Expect, response: Dict[str, Any]) -> str:
    """
    One line on a check that did not hold: what it wanted and, where that
    is a number, what came instead.
    """

    if check.negative:
        return f'{_describe_check_neutral(check)} found what must not be there'

    if check.type == 'word':
        words = ', '.join(repr(word) for word in check.words)
        return f'word check did not find {words}'

    if check.type == 'status':
        statuses = ', '.join(str(code) for code in check.status)
        return f'status check did not get {statuses} (or any of them) but {response["status_code"]}'

    if check.type == 'regex':
        return f'regex check did not match'

    if check.type == 'size':
        sizes = ', '.join(str(size) for size in check.size)
        return f'size check did not match {sizes}; the body has {len(response["body"])}'

    if check.type == 'dsl':
        return f'dsl check did not hold: {" and ".join(check.dsl)}, with duration {response["elapsed"]:.2f}, status_code {response["status_code"]}, content_length {len(response["body"])}'

    if check.type == 'callback':
        return f'callback check did not fire'

    return f'{check.type} check did not hold'


def _describe_check_held(check: Expect) -> str:
    """
    One line describing what a check expected, for the control-passes message.
    Mirrors _describe_check but in the affirmative — the check held.
    """

    if check.type == 'word':
        words = ', '.join(repr(word) for word in check.words)
        return f'word check found {words}'

    if check.type == 'status':
        statuses = ', '.join(str(code) for code in check.status)
        return f'status check got {statuses}'

    if check.type == 'regex':
        return f'regex check matched'

    if check.type == 'size':
        sizes = ', '.join(str(size) for size in check.size)
        return f'size check matched {sizes}'

    if check.type == 'dsl':
        return f'dsl check held'

    if check.type == 'callback':
        return f'callback check fired'

    return f'{check.type} check held'


def _describe_check_neutral(check: Expect) -> str:
    """
    One line describing what a check tests, for the per-check matrix.
    Neutral — neither 'did not' nor 'did' — so the same description reads
    correctly whether the check held or not. Without this the matrix says
    'word check did not find admin: first yes' which is contradictory and
    means the opposite of what it says.

    For a negative check (inverted), the description says 'not' so the
    matrix reads correctly: 'word check not for admin: first yes' means
    the word was NOT found (the check held because it is inverted).
    """

    negate = 'not ' if check.negative else ''

    if check.type == 'word':
        words = ', '.join(repr(word) for word in check.words)
        return f'word check {negate}for {words}'

    if check.type == 'status':
        statuses = ', '.join(str(code) for code in check.status)
        return f'status check {negate}for {statuses}'

    if check.type == 'regex':
        return f'regex check {negate}' if check.negative else 'regex check'

    if check.type == 'size':
        sizes = ', '.join(str(size) for size in check.size)
        return f'size check {negate}for {sizes}'

    if check.type == 'dsl':
        return f'dsl check {negate}' if check.negative else 'dsl check'

    if check.type == 'callback':
        return f'callback check {negate}' if check.negative else 'callback check'

    return f'{check.type} check {negate}'.rstrip()


async def _check_one(check: Expect, response: Dict[str, Any], oob: Any = None, before: int = 0) -> bool:
    """
    One check on one answer, with the matchers the signatures use.

    DSL checks are evaluated on the response metrics alone, never on a
    page's text as an expression, so a target cannot inject code. Regex
    checks run on a bounded slice of the body, so a large or crafted
    response cannot slow the workstation down. Callback checks read the
    out-of-band store and only count interactions that arrived after
    `before`, so a control request that does not trigger a callback
    cannot pass the same check.
    """

    if check.type == 'callback':
        if oob is None:
            return check.negative

        interactions = oob.interactions(check.callback)
        result = len(interactions) > before

        return not result if check.negative else result

    if check.type == 'dsl':
        from app.core.signatures.dsl import DSLEngine

        engine = DSLEngine()
        result = all(engine.evaluate_condition(expression, response) for expression in check.dsl)

        return not result if check.negative else result

    if check.type == 'regex':
        part = MatcherEngine._get_part(response, check.part) or ''
        content = part[:MAX_REGEX_BODY]
        result = any(re.search(pattern, content, re.MULTILINE) is not None for pattern in check.regex)

        return not result if check.negative else result

    if check.type == 'size':
        return bool(response['sizes'].intersection(check.size)) is not check.negative

    return MatcherEngine.match({**check.model_dump(), 'condition': 'and'}, response, dsl_engine=None)
