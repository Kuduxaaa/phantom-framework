"""
Randomness analysis of token samples (`docs/guides/sequencer.md`).
"""

from typing import List, Literal, Optional

from pydantic import Field, model_validator

from app.schemas.common import ReadSchema, Schema


class SequencerSource(Schema):
    """
    Where to take tokens from in the workspace's history: a cookie set by the
    responses, a response header, or the first group of a pattern in the
    response bodies (decoded), from the flows a search finds or the ids
    given.
    """

    kind:     Literal['cookie', 'header', 'body']
    name:     Optional[str] = Field(default=None, max_length=200)
    pattern:  Optional[str] = Field(default=None, max_length=200)
    search:   Optional[str] = Field(default=None, max_length=255)
    flow_ids: List[int] = Field(default_factory=list, max_length=20_000)
    limit:    int = Field(default=5000, ge=1, le=20_000)

    @model_validator(mode='after')
    def needs_what_to_read(self) -> 'SequencerSource':
        if self.kind in ('cookie', 'header') and not self.name:
            raise ValueError('a cookie or header source needs name')

        if self.kind == 'body' and not self.pattern:
            raise ValueError('a body source needs pattern')

        return self


class SequencerRequest(Schema):
    """
    Tokens to analyse: given directly, or read from history.
    """

    samples: Optional[List[str]] = Field(default=None, max_length=20_000)
    source:  Optional[SequencerSource] = None

    @model_validator(mode='after')
    def one_origin(self) -> 'SequencerRequest':
        if (self.samples is None) == (self.source is None):
            raise ValueError('give samples or source, not both')

        return self


class PositionRead(ReadSchema):
    position: int
    distinct: int
    entropy:  float
    bits:     float


class FipsRead(ReadSchema):
    name:   str
    passed: bool
    value:  float
    bounds: str


class SequencerRead(ReadSchema):
    """
    The analysis; it never contains the tokens.
    """

    samples:        int
    distinct:       int
    duplicates:     int
    min_length:     int
    max_length:     int
    alphabet:       int
    estimated_bits: float
    bit_limit:      float
    verdict:        Literal['insufficient', 'weak', 'reasonable', 'strong']
    summary:        str
    positions:      List[PositionRead]
    fips:           List[FipsRead]
    fips_note:      Optional[str] = None
    limitations:    List[str]
    flows_read:     Optional[int] = None
