"""
Finding import requests and results (`docs/guides/findings.md`, "Import
and export").
"""

from typing import Annotated, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints

from app.schemas.common import Schema


MAX_IMPORT_BYTES = 5_000_000

MAX_IMPORT_ROWS = 5_000

ImportFormat = Literal['json', 'csv', 'sarif', 'nuclei', 'zap', 'dependencies', 'sbom']

ExportFormat = Literal['json', 'csv', 'sarif']


class FindingImport(Schema):
    """
    A JSON, CSV or SARIF text, or a Nuclei or ZAP report, to import. Rows
    name their target by identifier, or by the host of their URL, else
    `target_id` is used. Results of other scanners outside the workspace's
    scope are refused.
    `dependencies` reads a lock file and `sbom` a CycloneDX or SPDX bill
    of materials, each asking OSV.dev about its packages.
    `dry_run` (default true) previews without saving.
    """

    format:    ImportFormat
    content:   Annotated[str, StringConstraints(min_length=1, max_length=MAX_IMPORT_BYTES)]
    target_id: Optional[int] = None
    dry_run:   bool = True


class ImportRowError(BaseModel):
    row:    int
    reason: str


class ImportPreview(BaseModel):
    row:       int
    title:     str
    severity:  str
    target:    str
    existing:  bool = False
    returned:  bool = False


class FindingImportResult(BaseModel):
    """
    Outcome of an import or its dry run.

    Attributes:
        rows: Rows read.
        valid: Rows that describe a finding on a known target.
        created: Findings created (0 in a dry run).
        existing: Valid rows matching a finding already in the workspace
            (same duplicate key); never created again.
        errors: Skipped rows with the reason (first 100).
        error_count: Every skipped row.
        preview: The first 50 valid rows.
        fresh: Rows that are not a known problem, most severe first
            (first 100): new ones, and those `returned` after every
            matching finding was resolved.
        fresh_by_severity: Every such row, counted.
        notes: What a source archive held and what could not be checked.
    """

    rows:        int
    valid:       int
    created:     int
    existing:    int
    errors:      List[ImportRowError] = Field(default_factory=list)
    error_count: int = 0
    preview:     List[ImportPreview] = Field(default_factory=list)
    fresh:       List[ImportPreview] = Field(default_factory=list)
    fresh_by_severity: Dict[str, int] = Field(default_factory=dict)
    notes:       List[str] = Field(default_factory=list)
    dry_run:     bool


class ExportReviewItem(BaseModel):
    id:     int
    title:  str
    fields: List[str]
    kinds:  List[str]


class ExportReview(BaseModel):
    """
    What an export would carry before it is made: how many findings (or
    requests, for HAR; `checked` says how many were read),
    how many hold credentials (by kind and by field), the first findings
    with them, and what the export policy does with them (`redact`,
    `reveal` or `ask`).
    """

    findings:     int
    with_secrets: int
    by_kind:      Dict[str, int] = Field(default_factory=dict)
    by_field:     Dict[str, int] = Field(default_factory=dict)
    items:        List[ExportReviewItem] = Field(default_factory=list)
    policy:       str
    checked:      Optional[int] = None
