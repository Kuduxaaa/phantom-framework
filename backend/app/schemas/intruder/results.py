"""
Estimate and result schemas (`docs/guides/intruder.md`).
"""

from typing import List, Literal, Optional, Tuple

from pydantic import Field

from app.schemas.common import ReadSchema, UTCDateTime
from app.schemas.proxy import MessageBody


ResultSort = Literal['index', 'status', 'length', 'time', 'distance']

SortOrder = Literal['asc', 'desc']


class EstimatePosition(ReadSchema):
    """
    A position with the set that feeds it.
    """

    name:  str
    base:  str
    set:   Optional[str] = None
    count: int


class EstimateSet(ReadSchema):
    """
    A payload set and its size.
    """

    key:             str
    kind:            Literal['collection', 'list', 'numbers', 'null']
    count:           int
    steps:           List[str]
    collection_id:   Optional[int] = None
    collection_name: Optional[str] = None


class QuotaRead(ReadSchema):
    """
    The quota of whoever starts the attack.
    """

    max_requests: int
    max_rate:     Optional[float] = None
    agent:        bool


class EstimateRead(ReadSchema):
    """
    What an attack would send; `problems` stop it from starting.
    """

    total:     int
    strategy:  str
    positions: List[EstimatePosition]
    sets:      List[EstimateSet]
    warnings:  List[str]
    problems:  List[str]
    can_start: bool
    baseline:  bool = False
    seconds:   float
    quota:     QuotaRead


class ResultPayload(ReadSchema):
    """
    The payload one position received. `captured` marks a value taken
    from a collection item lifted from captured traffic.
    """

    position: str
    value:    str
    captured: bool = False


class ResultSummary(ReadSchema):
    """
    One row of the results table.
    """

    index:       int
    payloads:    List[ResultPayload]
    method:      str
    url:         str
    status_code: Optional[int] = None
    length:      int
    duration_ms: Optional[int] = None
    matched:     List[str] = Field(default_factory=list)
    error:       Optional[str] = None
    sent:        bool
    attempts:    int


class ResultPage(ReadSchema):
    """
    One page of results; pass `next_cursor` back as `after`. `original` is
    the baseline row (the template with its base values), pinned above the
    table; it is None when the attack has none.
    """

    attack_id:   int
    items:       List[ResultSummary]
    original:    Optional[ResultSummary] = None
    next_cursor: Optional[str] = None


class ResultDetail(ResultSummary):
    """
    One result with the request sent and the response received.
    """

    request_headers:    List[Tuple[str, str]] = Field(default_factory=list)
    request_body:       Optional[MessageBody] = None
    request_size:       int = 0
    request_truncated:  bool = False
    response_headers:   List[Tuple[str, str]] = Field(default_factory=list)
    response_body:      Optional[MessageBody] = None
    response_truncated: bool = False
    mime_type:          Optional[str] = None
    observed_at:        Optional[UTCDateTime] = None
