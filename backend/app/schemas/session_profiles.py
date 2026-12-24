"""
Session profiles (`docs/guides/session-profiles.md`). Values go in and
never come out: reads carry names, scopes and, for the user, the last
four characters of long values.
"""

from typing import Annotated, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


TokenName = Annotated[str, StringConstraints(min_length=1, max_length=128, pattern=r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")]

SafeValue = Annotated[str, StringConstraints(max_length=8192, pattern=r'^[^\r\n\x00]*$')]

Health = Literal['unknown', 'healthy', 'expired', 'failing']


class HeaderInput(Schema):
    """
    A header; `value: null` keeps the stored value of the same name.
    """

    name:  TokenName
    value: Optional[SafeValue] = None


class CookieInput(Schema):
    """
    A jar cookie; `value: null` keeps the stored value of the same name,
    domain and path.
    """

    name:      TokenName
    value:     Optional[Annotated[str, StringConstraints(max_length=8192, pattern=r'^[^\r\n\x00;]*$')]] = None
    domain:    Annotated[str, StringConstraints(min_length=1, max_length=255, pattern=r'^\.?[A-Za-z0-9.-]+$')]
    path:      Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r'^/[^\s;]*$')] = '/'
    host_only: bool = False


class ProfileCheck(Schema):
    """
    The request that tells whether the identity still works: its answer
    must have `expect_status` (when set) and contain `expect_text` (when
    set).
    """

    method:        Literal['GET', 'HEAD', 'POST'] = 'GET'
    url:           Annotated[str, StringConstraints(min_length=1, max_length=2048, pattern=r'^https?://\S+$')]
    expect_status: Optional[int] = Field(default=200, ge=100, le=599)
    expect_text:   Optional[Annotated[str, StringConstraints(max_length=200)]] = None


class SessionProfileCreate(Schema):
    name:        Annotated[str, StringConstraints(min_length=1, max_length=80, strip_whitespace=True)]
    role:        Optional[Annotated[str, StringConstraints(max_length=64, strip_whitespace=True)]] = None
    description: Optional[Annotated[str, StringConstraints(max_length=500)]] = None
    headers:     List[HeaderInput] = Field(default_factory=list, max_length=50)
    cookies:     List[CookieInput] = Field(default_factory=list, max_length=200)
    check:       Optional[ProfileCheck] = None


class SessionProfileUpdate(Schema):
    """
    Changes; omitted fields are unchanged. `headers` and `cookies`, when
    given, are the whole new set (values left null are kept).
    """

    name:        Optional[Annotated[str, StringConstraints(min_length=1, max_length=80, strip_whitespace=True)]] = None
    role:        Optional[Annotated[str, StringConstraints(max_length=64, strip_whitespace=True)]] = None
    description: Optional[Annotated[str, StringConstraints(max_length=500)]] = None
    headers:     Optional[List[HeaderInput]] = Field(default=None, max_length=50)
    cookies:     Optional[List[CookieInput]] = Field(default=None, max_length=200)
    check:       Optional[ProfileCheck] = None


class HeaderRead(ReadSchema):
    name: str
    hint: str = ''


class CookieRead(ReadSchema):
    name:      str
    domain:    str
    path:      str
    host_only: bool
    hint:      str = ''


class SessionProfileRead(ReadSchema):
    id:                int
    name:              str
    role:              Optional[str] = None
    description:       Optional[str] = None
    headers:           List[HeaderRead]
    cookies:           List[CookieRead]
    check:             Optional[ProfileCheck] = None
    health:            Health
    health_note:       Optional[str] = None
    health_checked_at: Optional[UTCDateTime] = None
    has_login:         bool = False
    created_at:        UTCDateTime
    updated_at:        Optional[UTCDateTime] = None
