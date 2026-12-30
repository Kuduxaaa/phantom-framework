"""
Login recipes of session profiles (`docs/guides/session-profiles.md`).
Secret values go in and never come out: reads carry their names and,
for the user, the last four characters of long values.
"""

from typing import Annotated, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.session_profiles import SessionProfileRead, TokenName


ValueName = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r'^[A-Za-z_][A-Za-z0-9_]*$')]

Template = Annotated[str, StringConstraints(max_length=8192, pattern=r'^[^\r\n\x00]*$')]


class LoginExtract(Schema):
    """
    Take a value out of a step's answer, usable later as `{{name}}`.
    """

    name:   ValueName
    source: Literal['header', 'json', 'regex']
    expr:   Annotated[str, StringConstraints(min_length=1, max_length=500)]


class LoginStep(Schema):
    """
    One request of a recipe; `{{name}}` references are filled from the
    profile's secrets and earlier extractions. The profile's cookie jar
    is sent and grows with every answer.
    """

    name:          Optional[Annotated[str, StringConstraints(max_length=120, strip_whitespace=True)]] = None
    method:        Literal['GET', 'POST', 'PUT', 'PATCH'] = 'POST'
    url:           Annotated[str, StringConstraints(min_length=1, max_length=2048, pattern=r'^(https?://|\{\{)\S+$')]
    headers:       List[List[Template]] = Field(default_factory=list, max_length=50)
    body:          Optional[Annotated[str, StringConstraints(max_length=100_000)]] = None
    extract:       List[LoginExtract] = Field(default_factory=list, max_length=10)
    expect_status: Optional[int] = Field(default=None, ge=100, le=599)


class LoginApply(Schema):
    """
    A profile header rebuilt after the recipe ran, such as
    `Authorization: Bearer {{token}}`.
    """

    name:     TokenName
    template: Template


class LoginRecipe(Schema):
    """
    The recipe; `refresh_minutes` signs in again on that period once the
    user has run it (None never refreshes on its own).
    """

    steps:           List[LoginStep] = Field(min_length=1, max_length=10)
    apply:           List[LoginApply] = Field(default_factory=list, max_length=20)
    refresh_minutes: Optional[int] = Field(default=None, ge=5, le=1440)


class SecretInput(Schema):
    """
    A named secret the recipe refers to; `value: null` keeps the stored
    value of that name.
    """

    name:  ValueName
    value: Optional[Annotated[str, StringConstraints(max_length=8192)]] = None


class LoginUpdate(Schema):
    """
    Replace the recipe and its secrets (the whole set; a secret left out
    is removed). Secret values written in the recipe itself are turned
    into references before it is stored.
    """

    recipe:  Optional[LoginRecipe] = None
    secrets: List[SecretInput] = Field(default_factory=list, max_length=30)


class SecretRead(ReadSchema):
    name: str
    hint: str = ''


class LoginRead(ReadSchema):
    """
    A profile's recipe, its secrets by name, the references nothing
    fills, and when it last ran.
    """

    profile_id:   int
    recipe:       Optional[LoginRecipe] = None
    secrets:      List[SecretRead] = Field(default_factory=list)
    unresolved:   List[str] = Field(default_factory=list)
    login_ran_at: Optional[UTCDateTime] = None


class LoginDraft(Schema):
    """
    Draft recipe steps from captured requests, in this order.
    """

    flow_ids: List[int] = Field(min_length=1, max_length=10)


class LoginStepResult(ReadSchema):
    """
    What one step met: its recorded request, status, the values it took
    (names only) and why it stopped the recipe.
    """

    name:      str
    flow_id:   Optional[int] = None
    status:    Optional[int] = None
    extracted: List[str] = Field(default_factory=list)
    error:     Optional[str] = None


class LoginRunRead(ReadSchema):
    """
    A recipe run: whether it signed in, each step, and the profile after.
    """

    ok:      bool
    steps:   List[LoginStepResult]
    profile: SessionProfileRead
