"""
Out-of-band callbacks: what clients send and read.
"""

from typing import Annotated, List, Optional

from pydantic import AfterValidator, StringConstraints

from app.core.oob import valid_address
from app.schemas.common import ReadSchema, Schema, UTCDateTime


class OobTokenCreate(Schema):
    """
    A new callback URL.

    Attributes:
        label: What it is for, shown in the list.
    """

    label: Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)] = ''


class OobInteractionRead(ReadSchema):
    protocol: str
    method:   str
    path:     str
    headers:  List[List[str]]
    body:     str
    remote:   str
    at:       UTCDateTime


class OobTokenRead(ReadSchema):
    """
    A callback URL and what reached it.
    """

    token:        str
    url:          str
    label:        str
    created_at:   UTCDateTime
    interactions: int
    last_at:      Optional[UTCDateTime] = None


class OobTokenDetail(OobTokenRead):
    items: List[OobInteractionRead]


class OobStatus(ReadSchema):
    """
    Whether callbacks can reach Phantom.

    Attributes:
        available: An address is set.
        base_url: The address callbacks use, or None.
        saved: It was set in the interface, not by PHANTOM_OOB_URL.
        local_url: Phantom's address for targets on this machine.
    """

    available: bool
    base_url:  Optional[str] = None
    saved:     bool = False
    local_url: Optional[str] = None


class OobAddress(Schema):
    """
    Where targets reach Phantom; None goes back to PHANTOM_OOB_URL.
    """

    url: Optional[Annotated[str, StringConstraints(strip_whitespace=True, max_length=512), AfterValidator(valid_address)]] = None
