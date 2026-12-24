"""
Schemas of HAR import results (`docs/guides/proxy/har.md`).
"""

from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class HarSkipped(BaseModel):
    """
    One entry that was not imported.

    Attributes:
        index: Position in `log.entries`, from 0.
        reason: Why it was skipped; never repeats the rejected value.
    """

    index:  int
    reason: str


class HarHost(BaseModel):
    """
    A host of the valid entries.
    """

    host:     str
    count:    int
    in_scope: bool


class HarEntrySummary(BaseModel):
    """
    One entry as it will be (or was) stored.
    """

    index:          int
    method:         str
    url:            str
    host:           str
    status_code:    Optional[int] = None
    in_scope:       bool
    started_at:     datetime
    duration_ms:    Optional[int] = None
    request_bytes:  int
    response_bytes: int
    mime_type:      Optional[str] = None
    truncated:      bool = False


class HarImportResult(BaseModel):
    """
    What a HAR import stored, or would store with `dry_run`.

    `entries` counts the file's entries, `valid` those that passed
    validation and `skipped` those that did not (`skip_reasons` counts
    them by reason, `skipped_entries` lists the first ones). Valid
    entries split into `in_scope` and `out_of_scope` under the workspace's
    scope at import time. `imported` is the number of flows stored (or
    that would be stored): every valid entry, or only in-scope ones with
    `in_scope_only`. `redacted_source` is true when the file is a
    redacted Phantom export, so its masked values are placeholders.
    """

    dry_run:          bool
    entries:          int
    valid:            int
    skipped:          int
    skip_reasons:     Dict[str, int] = Field(default_factory=dict)
    skipped_entries:  List[HarSkipped] = Field(default_factory=list)
    in_scope:         int
    out_of_scope:     int
    imported:         int
    hosts:            List[HarHost] = Field(default_factory=list)
    bytes:            int
    body_bytes:       int
    truncated_bodies: int
    redacted_source:  bool = False
    creator:          Optional[Dict[str, str]] = None
    batch:            Optional[str] = None
    preview:          List[HarEntrySummary] = Field(default_factory=list)
