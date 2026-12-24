"""
What the engine found about a skill: validation issues, scanner flags,
dependency, capability and grant checks, and resolved references.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class IssueRead(BaseModel):
    """
    One validation problem.
    """

    code:    str
    message: str
    field:   Optional[str] = None


class FlagRead(BaseModel):
    """
    One instruction the scanner flagged.
    """

    rule:     str
    category: str
    severity: str
    location: str
    line:     int
    excerpt:  str


class DependencyCheck(BaseModel):
    """
    One dependency: `ok`, `missing`, `conflict` (no version in range) or
    `disabled`.
    """

    id:      str
    range:   str
    status:  str
    version: Optional[str] = None
    scope:   Optional[str] = None


class CapabilityCheck(BaseModel):
    """
    One capability the skill refers to and whether the reader may use it.
    """

    id:      str
    known:   bool
    label:   Optional[str] = None
    grant:   Optional[str] = None
    agents:  bool = True
    granted: Optional[bool] = None


class GrantCheck(BaseModel):
    """
    One grant the skill expects and whether the reader holds it.
    """

    grant:   str
    granted: bool


class ReferenceRead(BaseModel):
    """
    One reference, resolved for the reader. `visible` is false when the
    reader may not read the object's kind or workspace; nothing else is told.
    """

    kind:    str
    id:      str
    label:   Optional[str] = None
    exists:  Optional[bool] = None
    visible: bool = True


class SkillChecks(BaseModel):
    """
    What the engine checked against the registry and the reader.
    """

    ok:             bool
    dependencies:   List[DependencyCheck] = []
    capabilities:   List[CapabilityCheck] = []
    grants:         List[GrantCheck] = []
    missing_grants: List[str] = []


class ValidationRead(BaseModel):
    """
    The result of validating content without saving it.
    """

    valid:    bool
    errors:   List[IssueRead]
    warnings: List[IssueRead]
    flags:    List[FlagRead]
    checks:   Optional[SkillChecks] = None
    document: Optional[Dict[str, Any]] = None
