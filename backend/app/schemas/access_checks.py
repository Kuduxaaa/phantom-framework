"""
Access check schemas (`docs/guides/access-check.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints

from app.core.access.limits import DEFAULT_RATE, MAX_ACCOUNTS, MAX_FLOWS, MAX_RATE
from app.schemas.common import ReadSchema, Schema, UTCDateTime


AccountKey = Annotated[str, StringConstraints(pattern=r'^(signed_out|p[0-9]{1,12})$')]

Verdict = Literal['waiting', 'owner', 'same', 'different', 'refused', 'failed']

RowState = Literal['waiting', 'exposed', 'open', 'generic', 'unclear', 'protected', 'public', 'expected']

CheckStatus = Literal['running', 'completed', 'cancelled', 'stopped', 'failed']


class AccessSelection(Schema):
    """
    Captured requests to check, and whether those that change data are
    included.
    """

    flow_ids: List[int] = Field(min_length=1, max_length=MAX_FLOWS)
    unsafe:   bool = False


class AccessCheckCreate(AccessSelection):
    """
    A check to run now.

    `profile_ids` names the saved accounts to send as (all of them when
    omitted); signed out is always included. `owner` is the account the
    requests were captured with, for requests that do not show it
    themselves. `trusted` are accounts allowed to see everything, such as
    an administrator: what they get is never reported.
    """

    name:        Optional[Annotated[str, StringConstraints(min_length=1, max_length=200)]] = None
    profile_ids: Optional[List[int]] = Field(default=None, min_length=1, max_length=MAX_ACCOUNTS)
    owner:       Optional[AccountKey] = None
    trusted:     List[AccountKey] = Field(default_factory=list, max_length=MAX_ACCOUNTS)
    rate:        float = Field(default=DEFAULT_RATE, ge=0.5, le=MAX_RATE)


class AccessCheckUpdate(Schema):
    """
    Read the results again with another owner or other trusted accounts;
    nothing is sent.
    """

    name:    Optional[Annotated[str, StringConstraints(min_length=1, max_length=200)]] = None
    owner:   Optional[AccountKey] = None
    trusted: Optional[List[AccountKey]] = Field(default=None, max_length=MAX_ACCOUNTS)


class AccessPreview(ReadSchema):
    """
    What a selection comes to before anything is sent: requests kept and
    left out by reason, their hosts, how many of them change data, the
    accounts recognised as their owner, and how many show no owner.
    """

    requests:     int
    changing:     int
    capped:       bool
    hosts:        List[str]
    out_of_scope: List[str]
    skipped:      Dict[str, int]
    owners:       Dict[str, int]
    unknown:      int
    label:        str


class AccessAccount(ReadSchema):
    """
    An account of a check as it was: its key, name and role, and a
    warning code when its answers should not be trusted.
    """

    key:        str
    profile_id: Optional[int] = None
    name:       str
    role:       Optional[str] = None
    warning:    Optional[Literal['signed_out', 'no_sign_in', 'got_everything']] = None


class AccessOptions(ReadSchema):
    unsafe:  bool = False
    rate:    float = DEFAULT_RATE
    owner:   Optional[str] = None
    trusted: List[str] = Field(default_factory=list)


class AccessCell(ReadSchema):
    """
    What one account got for one request. `was` is its verdict in the
    previous run when that was another one.
    """

    verdict:     Verdict = 'waiting'
    reason:      Optional[str] = None
    status:      Optional[int] = None
    size:        Optional[int] = None
    similarity:  Optional[int] = None
    duration_ms: Optional[int] = None
    flow_id:     Optional[int] = None
    error:       Optional[str] = None
    was:         Optional[Verdict] = None


class AccessRowRead(ReadSchema):
    """
    One request of a check and what every account got.
    """

    id:               int
    position:         int
    flow_id:          int
    baseline_flow_id: Optional[int] = None
    method:           str
    scheme:           str
    host:             str
    port:             int
    path:             str
    query:            Optional[str] = None
    pattern:          str
    status_code:      Optional[int] = None
    size:             Optional[int] = None
    owner:            Optional[str] = None
    facts:            Dict[str, Any]
    cells:            Dict[str, AccessCell]
    state:            RowState
    score:            int
    note:             Optional[str] = None
    change:           Optional[Literal['fixed', 'new', 'still']] = None
    finding_id:       Optional[int] = None


class AccessCheckSummary(ReadSchema):
    """
    A check without its rows. `counts` are its rows by state.
    """

    id:          int
    vault_id:    int
    previous_id: Optional[int] = None
    name:        str
    status:      CheckStatus
    actor:       Literal['user', 'agent']
    accounts:    List[AccessAccount]
    options:     AccessOptions
    skipped:     Dict[str, int]
    counts:      Dict[str, int]
    total:       int
    sent:        int
    error:       Optional[str] = None
    created_at:  Optional[UTCDateTime] = None
    finished_at: Optional[UTCDateTime] = None


class AccessCheckRead(AccessCheckSummary):
    """
    A check with its rows, the ones that matter first.
    """

    rows: List[AccessRowRead]


class AccessFindingCreate(Schema):
    """
    The account whose answer the finding is about; the first one that got
    the owner's data when omitted.
    """

    account: Optional[AccountKey] = None


class AccessFindingRead(ReadSchema):
    finding_id: int
    title:      str
    row:        AccessRowRead


class AccessExpectationRead(ReadSchema):
    """
    An address marked as fine for everybody.
    """

    id:         int
    method:     str
    host:       str
    pattern:    str
    created_at: Optional[UTCDateTime] = None


class SignInRead(ReadSchema):
    """
    A sign-in seen in recent history that is not a saved account yet: the
    newest request that carries it, how many do, and the names (never the
    values) of what it is made of. `hint` is its last four characters.
    """

    flow_id:   int
    host:      str
    names:     List[str]
    hint:      str
    requests:  int
    last_seen: Optional[UTCDateTime] = None


class AccountFromFlow(Schema):
    """
    Save the sign-in a captured request carries as a test account.
    """

    flow_id: int
    name:    Annotated[str, StringConstraints(min_length=1, max_length=80)]
    role:    Optional[Annotated[str, StringConstraints(max_length=64)]] = None
