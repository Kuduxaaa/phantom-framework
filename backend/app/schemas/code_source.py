"""
Code source schemas (`docs/guides/findings.md`, "Source code").
"""

from typing import Annotated, Literal, Optional

from pydantic import Field, StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime


class CodeSourceCreate(Schema):
    """
    A Git repository to check source code from: a name, its HTTPS or
    SSH URL and, for a private one, a credential for that transport —
    HTTPS a username and a token or password, sent as HTTP Basic;
    SSH a private key. None of it is returned once saved.
    """

    name:        Annotated[str, StringConstraints(min_length=1, max_length=120, strip_whitespace=True)]
    url:         Annotated[str, StringConstraints(min_length=9, max_length=1000, strip_whitespace=True)]
    username:    Optional[Annotated[str, StringConstraints(max_length=200, strip_whitespace=True)]] = None
    token:       Optional[Annotated[str, StringConstraints(max_length=2000)]] = None
    private_key: Optional[Annotated[str, StringConstraints(max_length=20_000, strip_whitespace=True)]] = None


class CodeSourceRead(ReadSchema):
    """
    A saved repository, never its credentials.

    Attributes:
        auth: `'basic'`, `'ssh'`, or absent for a public repository.
        host_key_fingerprint: The SSH host key pinned on the first
            check of an SSH source, once there has been one.
    """

    id:                    int
    name:                  str
    url:                   str
    auth:                  Optional[Literal['basic', 'ssh']] = None
    host_key_fingerprint:  Optional[str] = None
    created_at:            UTCDateTime


class CodeSourceCheck(Schema):
    """
    What to check: the branch, tag or commit, the target the code
    belongs to, and whether to only preview.
    """

    ref:       Annotated[str, StringConstraints(min_length=1, max_length=250, strip_whitespace=True)] = Field(description='A branch, tag or commit.')
    target_id: int
    dry_run:   bool = True
