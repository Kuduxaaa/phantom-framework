"""
History retention, pruning and storage statistics schemas
(`docs/guides/proxy/capture.md`).
"""

from typing import List, Dict, Optional

from pydantic import Field

from app.core.capture.limits import (
    DEFAULT_PRUNE_INTERVAL,
    MAX_PRUNE_INTERVAL,
    MAX_RETAINED_BODY_BYTES,
    MAX_RETAINED_FLOWS,
    MAX_RETENTION_DAYS,
    MIN_PRUNE_INTERVAL,
)
from app.schemas.common import ReadSchema, Schema, UTCDateTime


class RetentionLimits(Schema):
    """
    Limits applied to the history.

    A limit left out (None) does not apply. Annotated flows (bookmark,
    note or tag) count towards the limits but are kept unless
    `include_annotated` is true; flows linked to a finding as evidence are
    always kept.

    Attributes:
        max_flows: Flows kept; the oldest go first.
        max_body_bytes: Stored bytes (bodies and WebSocket frame
            payloads) kept; the oldest flows go first.
        max_age_days: Flows recorded longer ago than this go.
        include_annotated: Annotated flows may be deleted too.
    """

    max_flows:         Optional[int] = Field(default=None, ge=1, le=MAX_RETAINED_FLOWS)
    max_body_bytes:    Optional[int] = Field(default=None, ge=0, le=MAX_RETAINED_BODY_BYTES)
    max_age_days:      Optional[int] = Field(default=None, ge=1, le=MAX_RETENTION_DAYS)
    include_annotated: bool          = False

    @property
    def unlimited(self) -> bool:
        """
        Whether no limit is set.
        """

        return self.max_flows is None and self.max_body_bytes is None and self.max_age_days is None


class RetentionPolicy(RetentionLimits):
    """
    The saved retention policy (full replacement on PUT).

    Attributes:
        enabled: Enforce the limits on a schedule.
        interval_minutes: Minutes between scheduled runs.
    """

    enabled:          bool = False
    interval_minutes: int  = Field(default=DEFAULT_PRUNE_INTERVAL, ge=MIN_PRUNE_INTERVAL, le=MAX_PRUNE_INTERVAL)

    def limits(self) -> RetentionLimits:
        """
        The limits of the policy without its schedule.

        Returns:
            RetentionLimits.
        """

        return RetentionLimits(
            max_flows         = self.max_flows,
            max_body_bytes    = self.max_body_bytes,
            max_age_days      = self.max_age_days,
            include_annotated = self.include_annotated,
        )


class RetentionRun(ReadSchema):
    """
    Outcome of the last scheduled run.

    Attributes:
        at: When it finished.
        deleted: Flows deleted.
        bytes: Body bytes deleted.
        error: Failure description, if the run failed.
    """

    at:      UTCDateTime
    deleted: int
    bytes:   int
    error:   Optional[str] = None


class RetentionSettings(ReadSchema):
    """
    The saved policy and the last scheduled run.
    """

    policy:   RetentionPolicy
    last_run: Optional[RetentionRun] = None


class PruneRequest(Schema):
    """
    Prune the history now.

    Attributes:
        dry_run: Count only; delete nothing.
        limits: Limits to apply; the saved policy's limits when omitted
            (whether or not scheduled enforcement is enabled).
    """

    dry_run: bool                      = False
    limits:  Optional[RetentionLimits] = None


class PruneResult(ReadSchema):
    """
    What a prune deleted, or would delete in a dry run.

    Attributes:
        dry_run: Nothing was deleted.
        deleted: Flows deleted (or that would be).
        bytes: Their stored body bytes.
        by_reason: Deleted flows per first matching limit: age, count,
            bytes.
        annotated_kept: Annotated flows exempt from pruning.
        remaining_flows: Flows left afterwards.
        remaining_bytes: Stored body bytes left afterwards.
        limits: Limits applied.
    """
    dry_run:         bool
    deleted:         int
    bytes:           int
    by_reason:       Dict[str, int]
    annotated_kept:  int
    remaining_flows: int
    remaining_bytes: int
    limits:          RetentionLimits


class FlowStats(ReadSchema):
    """
    Storage statistics of a workspace's HTTP history.

    Attributes:
        flows: Stored flows.
        body_bytes: Stored bytes: request and response bodies plus
            WebSocket frame payloads (what `max_body_bytes` limits).
        request_body_bytes: Stored request body bytes.
        response_body_bytes: Stored response body bytes.
        frame_bytes: Stored WebSocket frame payload bytes.
        websocket_sessions: WebSocket sessions (flows of kind websocket).
        oldest_at: Recording time of the oldest flow.
        newest_at: Recording time of the newest flow.
        by_source: Flows per source (proxy, replay, import).
        annotated: Flows with a bookmark, note or tag.
        skipped_by_filter: Exchanges into this workspace the capture filter
            did not record since the backend started.
        skipped_by_reason: The same, per reason.
    """
    flows:               int
    body_bytes:          int
    request_body_bytes:  int
    response_body_bytes: int
    frame_bytes:         int = 0
    websocket_sessions:  int = 0
    oldest_at:           Optional[UTCDateTime] = None
    newest_at:           Optional[UTCDateTime] = None
    by_source:           Dict[str, int]
    annotated:           int
    skipped_by_filter:   int
    skipped_by_reason:   Dict[str, int]


class BodyStoreStats(ReadSchema):
    """
    The store of captured bodies, across workspace (`flow_blobs`).

    Attributes:
        bodies: Distinct bodies stored.
        bytes: Bytes they hold.
        references: Flow sides that point at a body.
        orphans: Bodies no flow refers to (removed by the next prune or
            verification).
    """

    bodies:     int
    bytes:      int
    references: int
    orphans:    int


class BodyStoreVerify(ReadSchema):
    """
    A full integrity check of the store: every body's SHA-256 recomputed.

    Attributes:
        checked: Bodies checked.
        broken: Hashes whose content no longer matches.
        orphans_removed: Bodies no flow referred to, removed.
    """

    checked:         int
    broken:          List[str]
    orphans_removed: int
