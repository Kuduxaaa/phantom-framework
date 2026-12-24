"""
Capture settings schemas (`docs/guides/proxy/capture.md`).
"""

from typing import Dict, List, Optional
from uuid import UUID

from pydantic import Field, model_validator

from app.core.capture.limits import (
    MAX_BODY_BYTES,
    MAX_CAPTURE_RULES,
    MAX_MEMORY_BUDGET,
    MAX_WS_BYTES,
    MAX_WS_FRAMES,
    MIN_BODY_BYTES,
    MIN_MEMORY_BUDGET,
)
from app.core.capture.rules import CaptureAction, CaptureField, CaptureOperator
from app.schemas.common import ReadSchema, Schema
from app.schemas.intercept import RuleNote, RuleValue


class CaptureRuleSpec(Schema):
    """
    A capture filter rule as sent by a client.

    Regex and list checks are made by the service, which names the rule
    index in its error.

    Attributes:
        id: UUID; a new one is assigned when omitted.
        enabled: Disabled rules are kept but never apply.
        action: 'include' (record only matching exchanges) or 'exclude'
            (never record matching exchanges).
        field: host, method, path, extension or mime.
        operator: equals, contains, starts_with, ends_with, wildcard,
            regex or one_of (comma-separated values).
        value: Text, pattern or list, at most 512 characters.
        negate: Invert the outcome.
        note: Free text.
    """

    id:       Optional[UUID] = None
    enabled:  bool = True
    action:   CaptureAction
    field:    CaptureField
    operator: CaptureOperator
    value:    RuleValue
    negate:   bool = False
    note:     Optional[RuleNote] = None


class CaptureRuleRead(ReadSchema):
    """
    A saved capture filter rule.
    """

    id:       str
    enabled:  bool
    action:   CaptureAction
    field:    CaptureField
    operator: CaptureOperator
    value:    str
    negate:   bool
    note:     Optional[str] = None


class CaptureSettingsUpdate(Schema):
    """
    Full replacement of the capture settings.

    Fields left out take their default, so a PUT never keeps a stale
    filter by accident.

    Attributes:
        in_scope_only: Record only hosts in the capture workspace's scope.
        exclude_static: Skip images, fonts, style sheets and media.
        rules: Include and exclude rules, in display order.
        max_body_bytes: Bytes kept per request or response body; None
            uses PROXY_BODY_LIMIT.
        memory_budget_bytes: Bytes all captured bodies in flight may hold
            together; None uses the default (128 MiB).
        ws_max_frames: WebSocket messages recorded per session; None uses
            the default (10,000).
        ws_max_bytes: WebSocket payload bytes stored per session; None
            uses the default (32 MiB).
    """

    in_scope_only:       bool                  = False
    exclude_static:      bool                  = False
    rules:               List[CaptureRuleSpec] = Field(default_factory=list, max_length=MAX_CAPTURE_RULES)
    max_body_bytes:      Optional[int]         = Field(default=None, ge=MIN_BODY_BYTES, le=MAX_BODY_BYTES)
    memory_budget_bytes: Optional[int]         = Field(default=None, ge=MIN_MEMORY_BUDGET, le=MAX_MEMORY_BUDGET)
    ws_max_frames:       Optional[int]         = Field(default=None, ge=1, le=MAX_WS_FRAMES)
    ws_max_bytes:        Optional[int]         = Field(default=None, ge=0, le=MAX_WS_BYTES)

    @model_validator(mode='after')
    def _budget_fits_a_body(self) -> 'CaptureSettingsUpdate':
        """
        Refuse a budget smaller than one body.

        Returns:
            The validated settings.

        Raises:
            ValueError: When both are given and the budget is smaller.
        """

        if self.max_body_bytes is not None and self.memory_budget_bytes is not None:
            if self.memory_budget_bytes < self.max_body_bytes:
                raise ValueError('memory_budget_bytes must be at least max_body_bytes')

        return self


class StaticPreset(ReadSchema):
    """
    What `exclude_static` skips.

    Attributes:
        extensions: Path extensions, without the dot.
        mime_types: Exact response media types.
        mime_prefixes: Media type prefixes, e.g. 'image/'.
    """

    extensions:    List[str]
    mime_types:    List[str]
    mime_prefixes: List[str]


class CaptureCounters(ReadSchema):
    """
    Capture counters since the backend started.

    Attributes:
        skipped: Exchanges relayed but not recorded by the filter.
        skipped_by_reason: The same, per reason (out_of_scope, static,
            excluded, not_included).
        dropped: Exchanges lost because the write queue was full.
        buffered_bytes: Body bytes held in memory right now.
        budget_truncations: Bodies and payloads cut short by the memory
            budget.
        ws_dropped_frames: WebSocket messages relayed but not recorded
            (session caps, full write queue).
    """

    skipped:            int
    skipped_by_reason:  Dict[str, int]
    dropped:            int
    buffered_bytes:     int
    budget_truncations: int
    ws_dropped_frames:  int = 0


class CaptureSettings(ReadSchema):
    """
    Capture settings in effect.

    Attributes:
        in_scope_only: Only in-scope hosts are recorded.
        exclude_static: Static assets are skipped.
        rules: Saved rules.
        max_body_bytes: Bytes kept per body (effective value).
        memory_budget_bytes: Shared in-flight budget (effective value).
        default_max_body_bytes: PROXY_BODY_LIMIT, used when not set.
        ws_max_frames: WebSocket messages recorded per session.
        ws_max_bytes: WebSocket payload bytes stored per session.
        static_preset: What `exclude_static` skips.
        counters: Counters since start.
    """

    in_scope_only:          bool
    exclude_static:         bool
    rules:                  List[CaptureRuleRead]
    max_body_bytes:         int
    memory_budget_bytes:    int
    default_max_body_bytes: int
    ws_max_frames:          int
    ws_max_bytes:           int
    static_preset:          StaticPreset
    counters:               CaptureCounters
