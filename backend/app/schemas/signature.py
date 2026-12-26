"""
Signature schemas.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints, model_validator

from app.models import SignatureSource
from app.schemas.common import ReadSchema, Schema, UTCDateTime


TemplateText = Annotated[str, StringConstraints(min_length=1, max_length=500_000)]


class SignatureCreate(Schema):
    """
    Payload for creating a user signature from YAML.
    """

    template: TemplateText


class SignatureUpdate(Schema):
    """
    Payload for editing a signature; omitted fields are left unchanged.
    """

    template:  Optional[TemplateText] = None
    is_active: Optional[bool] = None


SignatureKind = Literal['all', 'active', 'custom', 'imported']


class SignatureMatch(Schema):
    """
    What the library shows: a search, a filter and one of its groups.
    """

    search: Optional[str] = Field(default=None, max_length=255)
    kind:   SignatureKind = 'all'
    group:  Optional[str] = Field(default=None, max_length=100)


class SignatureBulk(Schema):
    """
    Turn signatures on or off, or delete custom ones, in one step: the
    ones listed in `ids`, or all that `match` finds.
    """

    ids:    Optional[List[int]] = Field(default=None, min_length=1, max_length=20_000)
    match:  Optional[SignatureMatch] = None
    action: Literal['on', 'off', 'delete']

    @model_validator(mode='after')
    def one_target(self) -> 'SignatureBulk':
        if (self.ids is None) == (self.match is None):
            raise ValueError('Give either ids or match')

        return self


class SignatureBulkResult(Schema):
    """
    How many signatures changed.
    """

    changed: int


class SignatureValidate(Schema):
    """
    Payload for validating YAML without saving it.
    """

    template: TemplateText


class ValidationReport(ReadSchema):
    """
    Result of parsing and validating a template with the backend engine.
    """

    valid:    bool
    errors:   List[str]
    metadata: Dict[str, Any] = {}


class SignatureRead(ReadSchema):
    """
    Signature summary as returned in lists.
    """

    id:              int
    signature_id:    str
    name:            str
    severity:        str
    category:        Optional[str] = None
    tags:            List[str] = []
    version:         str
    author:          Optional[str] = None
    description:     Optional[str] = None
    is_active:       bool
    source:          SignatureSource
    execution_count: int = 0
    success_count:   int = 0
    updated_at:      Optional[UTCDateTime] = None


class SignatureGroup(Schema):
    """
    One group of the library and its counts under the search and filter.
    """

    name:    str
    total:   int
    active:  int
    builtin: int


class SignaturePage(Schema):
    """
    A part of the library: `total` and `groups` are of all that matches,
    `counts` of the whole library by filter.
    """

    items:  List[SignatureRead]
    total:  int
    groups: List[SignatureGroup]
    counts: Dict[str, int]


class SignatureDetail(SignatureRead):
    """
    Signature including its YAML template and parsed structure.
    """

    template:   str
    matchers:   List[Dict[str, Any]] = []
    extractors: List[Dict[str, Any]] = []
    references: List[str] = []


class ImportedTemplate(Schema):
    """
    One template of an import: `new`, `changed` or `unchanged`, how many
    requests it sends to a target, and whether it starts turned off
    because it changes, locks or loads a target.
    """

    id:       str
    name:     str
    severity: str
    state:    Literal['new', 'changed', 'unchanged']
    requests: int
    quiet:    bool


class RefusedExample(Schema):
    """
    A file that was left out and what in it was the cause.
    """

    path:   str
    detail: str = ''


class RefusedTemplates(Schema):
    """
    Files left out for the same reason, with the first few of them.
    """

    reason:   str
    count:    int
    examples: List[RefusedExample] = []


class SignatureImportResult(Schema):
    """
    What an import of Nuclei templates did, or with `dry_run` would do.
    `requests` is what the new and changed templates that are turned on
    send to one target.
    """

    dry_run:   bool
    files:     int
    added:     int
    changed:   int
    unchanged: int
    quiet:     int
    requests:  int
    skipped:   int
    refused:   List[RefusedTemplates] = []
    templates: List[ImportedTemplate] = []


class SignatureRevisionRead(ReadSchema):
    """
    A kept template: version, SHA-256, where it came from (`user` edit or
    `builtin` update), who replaced it and when.
    """

    id:           int
    signature_pk: int
    version:      Optional[str] = None
    template:     str
    checksum:     str
    source:       str
    actor:        str
    created_at:   Optional[UTCDateTime] = None


class RepositoryCreate(Schema):
    """
    A template repository: a name, the HTTPS URL of its bundle, and
    optionally the SHA-256 you expect (a different bundle is not offered
    for approval).
    """

    name:   Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]
    url:    Annotated[str, StringConstraints(min_length=9, max_length=1000, strip_whitespace=True)]
    sha256: Optional[Annotated[str, StringConstraints(pattern=r'^[0-9a-fA-F]{64}$')]] = None


class RepositoryApprove(Schema):
    """
    Approve the pending bundle with the digest you reviewed.
    """

    sha256: Annotated[str, StringConstraints(pattern=r'^[0-9a-fA-F]{64}$')]


class RepositoryRead(ReadSchema):
    """
    A repository: what is pinned and installed, its state (`new`,
    `review`, `current`, `mismatch`, `failed`) and, while an update
    waits, its version, digest and review (added, changed, removed,
    invalid and conflicting templates).
    """

    id:             int
    name:           str
    url:            str
    pinned_version: Optional[str] = None
    pinned_sha256:  Optional[str] = None
    installed_at:   Optional[UTCDateTime] = None
    checked_at:     Optional[UTCDateTime] = None
    status:         str
    message:        Optional[str] = None
    installed:      int = 0
    pending:        Optional[Dict[str, Any]] = None
