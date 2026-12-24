"""
Attack configuration schemas: payload sources, processing steps,
matchers and run options (`docs/guides/intruder.md`).

Text is never trimmed here: a payload, a prefix or a template is used
exactly as given. The core (`app.core.intruder`) validates the semantics
again when it compiles a configuration.
"""

from typing import Annotated, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.core.intruder.limits import (
    DEFAULT_CONCURRENCY,
    DEFAULT_RATE,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    MAX_CONCURRENCY,
    MAX_FORMAT_CHARS,
    MAX_INLINE_ITEMS,
    MAX_JITTER_MS,
    MAX_PAYLOAD_CHARS,
    MAX_POSITIONS,
    MAX_RATE,
    MAX_RETRIES,
    MAX_STATUS_VALUES,
    MAX_STEP_CHARS,
    MAX_STEPS,
    MAX_TIMEOUT,
    MIN_CONCURRENCY,
    MIN_RATE,
    MIN_TIMEOUT,
)
from app.core.proxy.intercept_rules import MAX_VALUE_LENGTH


class Exact(BaseModel):
    """
    Base for configuration parts: unknown fields are refused and text is
    kept exactly as given.
    """

    model_config = ConfigDict(extra='forbid', str_strip_whitespace=False)


PayloadValue = Annotated[str, StringConstraints(max_length=MAX_PAYLOAD_CHARS)]

StepText = Annotated[str, StringConstraints(max_length=MAX_STEP_CHARS)]


class CollectionSourceSpec(Exact):
    """
    Values of a payload collection of this workspace or the global library.
    """

    kind:          Literal['collection']
    collection_id: int


class ListSourceSpec(Exact):
    """
    Values given inline.
    """

    kind:   Literal['list']
    values: List[PayloadValue] = Field(max_length=MAX_INLINE_ITEMS)


class NumberSourceSpec(Exact):
    """
    Inclusive number range, each number formatted with `format`.
    """

    kind:   Literal['numbers']
    start:  int
    stop:   int
    step:   int = 1
    format: Annotated[str, StringConstraints(min_length=1, max_length=MAX_FORMAT_CHARS)] = 'd'


class NullSourceSpec(Exact):
    """
    `count` empty payloads.
    """

    kind:  Literal['null']
    count: int = Field(ge=1)


SourceSpec = Annotated[
    Union[CollectionSourceSpec, ListSourceSpec, NumberSourceSpec, NullSourceSpec],
    Field(discriminator='kind'),
]


class AffixStep(Exact):
    """
    Prepend or append text.
    """

    op:    Literal['prefix', 'suffix']
    value: StepText


class ReplaceStep(Exact):
    """
    Replace every occurrence of `find`, a literal or a bounded regex.
    """

    op:      Literal['replace']
    find:    Annotated[str, StringConstraints(min_length=1, max_length=MAX_STEP_CHARS)]
    replace: StepText = ''
    regex:   bool = False


class UrlEncodeStep(Exact):
    """
    Percent-encode reserved characters, or every byte with `all`.
    """

    op:  Literal['url_encode']
    all: bool = False


class PlainStep(Exact):
    """
    A step without arguments.
    """

    op: Literal['url_decode', 'base64_encode', 'base64_decode', 'hex_encode', 'hex_decode']


class CaseStep(Exact):
    """
    Upper or lower case.
    """

    op:   Literal['case']
    mode: Literal['upper', 'lower']


class HashStep(Exact):
    """
    Hex digest of the UTF-8 bytes.
    """

    op:        Literal['hash']
    algorithm: Literal['md5', 'sha1', 'sha256', 'sha512']


StepSpec = Annotated[
    Union[AffixStep, ReplaceStep, UrlEncodeStep, PlainStep, CaseStep, HashStep],
    Field(discriminator='op'),
]


class PayloadSetSpec(Exact):
    """
    Where one position's payloads come from and how they are processed.

    `position` names the position it feeds (`1`, `2`, ...); omit it for
    the shared set that feeds every position without a set of its own.
    """

    position:   Optional[Annotated[str, StringConstraints(min_length=1, max_length=8)]] = None
    source:     SourceSpec
    processing: List[StepSpec] = Field(default_factory=list, max_length=MAX_STEPS)


MatcherId = Annotated[str, StringConstraints(pattern=r'^[A-Za-z0-9_.-]{1,32}$')]


class StatusMatcher(Exact):
    """
    Status code in a set.
    """

    kind:   Literal['status']
    id:     Optional[MatcherId] = None
    values: List[Annotated[int, Field(ge=100, le=599)]] = Field(min_length=1, max_length=MAX_STATUS_VALUES)
    negate: bool = False


class LengthMatcher(Exact):
    """
    Response body length within bounds.
    """

    kind:   Literal['length']
    id:     Optional[MatcherId] = None
    min:    Optional[int] = Field(default=None, ge=0)
    max:    Optional[int] = Field(default=None, ge=0)
    negate: bool = False


class TextMatcher(Exact):
    """
    Literal text or a bounded regex in the headers, the body or either.
    """

    kind:           Literal['text']
    id:             Optional[MatcherId] = None
    part:           Literal['headers', 'body', 'any'] = 'body'
    mode:           Literal['literal', 'regex'] = 'literal'
    value:          Annotated[str, StringConstraints(min_length=1, max_length=MAX_VALUE_LENGTH)]
    case_sensitive: bool = False
    negate:         bool = False


class TimeMatcher(Exact):
    """
    Response time above a bound.
    """

    kind:     Literal['time']
    id:       Optional[MatcherId] = None
    above_ms: int = Field(ge=0)
    negate:   bool = False


MatcherSpec = Annotated[
    Union[StatusMatcher, LengthMatcher, TextMatcher, TimeMatcher],
    Field(discriminator='kind'),
]


class RunOptionsSpec(Exact):
    """
    Concurrency, rate, jitter, timeout, retries and request handling.
    """

    concurrency:           int = Field(default=DEFAULT_CONCURRENCY, ge=MIN_CONCURRENCY, le=MAX_CONCURRENCY)
    rate:                  float = Field(default=DEFAULT_RATE, ge=MIN_RATE, le=MAX_RATE)
    jitter_ms:             int = Field(default=0, ge=0, le=MAX_JITTER_MS)
    timeout:               int = Field(default=DEFAULT_TIMEOUT, ge=MIN_TIMEOUT, le=MAX_TIMEOUT)
    retries:               int = Field(default=DEFAULT_RETRIES, ge=0, le=MAX_RETRIES)
    follow_redirects:      bool = False
    update_content_length: bool = True
    auth_failures:         int = Field(default=20, ge=0, le=1000)
    session_profile_id:    Optional[int] = Field(default=None, ge=1)
    baseline:              bool = True


MAX_SETS = MAX_POSITIONS + 1
"""
Most payload sets of one attack: one per position plus the shared set.
"""
