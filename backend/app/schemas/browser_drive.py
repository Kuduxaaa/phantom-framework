"""
Browser sessions and the steps taken in them
(`docs/guides/research-browser.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field, StringConstraints, model_validator

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.files.file import FileRead


SessionName = Annotated[str, StringConstraints(min_length=1, max_length=64, strip_whitespace=True, pattern=r'^[^\x00-\x1f/\\?#%]+$')]

Act = Literal['click', 'fill', 'select', 'press', 'hover', 'scroll', 'back', 'forward', 'reload', 'wait']


class BrowserSeatRead(ReadSchema):
    """
    A session of the browser.

    Attributes:
        name: `main`, or the account.
        isolated: Has cookies and storage of its own.
        profile_id: Session account it signed in with.
        holder: Who drives it: `agent`, `user` or nobody.
        by: The agent driving it.
        live: A page is under control.
        busy: A step is going.
    """

    name:       str
    isolated:   bool
    profile_id: Optional[int] = None
    holder:     Optional[Literal['agent', 'user']] = None
    by:         Optional[str] = None
    live:       bool = False
    busy:       bool = False
    url:        Optional[str] = None


class BrowserDriveRead(ReadSchema):
    """
    Attributes:
        running: The workspace's browser is open.
        windowed: It has a window on this machine's screen.
        sessions: Its sessions, `main` first.
    """

    running:  bool
    windowed: bool = True
    sessions: List[BrowserSeatRead]


class BrowserSeatCreate(Schema):
    """
    Open an isolated session: signed in as a session account, or clean.
    """

    name:       Optional[SessionName] = None
    profile_id: Optional[int] = Field(default=None, ge=1)

    @model_validator(mode='after')
    def named(self) -> 'BrowserSeatCreate':
        if self.name is None and self.profile_id is None:
            raise ValueError('Give a name or a session account')

        return self


class BrowserControl(Schema):
    """
    `user` takes the session over (agents are refused), null gives it back.
    """

    holder: Optional[Literal['user']] = None


class BrowserOpen(Schema):
    """
    Open an address. `page_id` uses a page that is already open.
    """

    url:     Annotated[str, StringConstraints(min_length=1, max_length=2048, strip_whitespace=True)]
    page_id: Optional[Annotated[str, StringConstraints(max_length=128)]] = None


class BrowserAct(Schema):
    """
    One action on the page under control.

    Attributes:
        ref: Element reference of the last view (`e12`).
        value: Text for `fill`, option for `select`.
        key: Key for `press` (`Enter`, `Escape`, `Tab`…).
        down: Direction of `scroll`.
        allow_changes: The step may send requests that change data; an
            agent waits for the user's approval first.
    """

    action:        Act
    ref:           Optional[Annotated[str, StringConstraints(max_length=16, pattern=r'^e\d+$')]] = None
    value:         Optional[Annotated[str, StringConstraints(max_length=10_000)]] = None
    key:           Optional[Annotated[str, StringConstraints(min_length=1, max_length=16)]] = None
    down:          bool = True
    allow_changes: bool = False

    @model_validator(mode='after')
    def complete(self) -> 'BrowserAct':
        if self.action in ('click', 'fill', 'select', 'hover') and self.ref is None:
            raise ValueError(f'{self.action} needs the ref of an element')

        if self.action in ('fill', 'select') and self.value is None:
            raise ValueError(f'{self.action} needs a value')

        if self.action == 'press' and self.key is None:
            raise ValueError('press needs a key')

        return self


class BrowserInput(Schema):
    """
    What the user does in the live view: a click at a point (fractions of
    the page's width and height), text, a key, or scrolling.
    """

    kind: Literal['click', 'text', 'key', 'scroll', 'back', 'forward', 'reload']
    x:    Optional[float] = Field(default=None, ge=0, le=1)
    y:    Optional[float] = Field(default=None, ge=0, le=1)
    text: Optional[Annotated[str, StringConstraints(max_length=10_000)]] = None
    dy:   float = Field(default=0, ge=-5000, le=5000)


class BrowserStepRead(ReadSchema):
    """
    One step (`app.models.browser_step`).
    """

    id:          int
    session:     str
    actor:       str
    agent_label: Optional[str] = None
    action:      str
    target:      Optional[str] = None
    url:         Optional[str] = None
    title:       Optional[str] = None
    status:      Literal['done', 'held', 'failed']
    note:        Optional[str] = None
    requests:    List[Dict[str, Any]]
    console:     List[Dict[str, Any]]
    dialogs:     List[Dict[str, Any]]
    proof:       Optional[str] = None
    picture:     bool
    duration_ms: int
    created_at:  Optional[UTCDateTime] = None


class BrowserResult(ReadSchema):
    """
    A step and what the page shows after it (`app.core.browser.view`);
    `page` is None when it could not be read.
    """

    step: BrowserStepRead
    page: Optional[Dict[str, Any]] = None


class BrowserAccountSave(Schema):
    """
    Keep the session's sign-in as a session account: an existing one, or
    a new one by name.
    """

    profile_id: Optional[int] = Field(default=None, ge=1)
    name:       Optional[Annotated[str, StringConstraints(min_length=1, max_length=80, strip_whitespace=True)]] = None


class BrowserStepEvidence(Schema):
    """
    Attach a step to a finding.
    """

    finding_id: int = Field(ge=1)
    note:       Optional[Annotated[str, StringConstraints(max_length=2000, strip_whitespace=True)]] = None


class BrowserEvidenceRead(ReadSchema):
    """
    Attributes:
        file: The step's picture in the workspace's files, if it had one.
        linked_flow_ids: Its requests linked to the finding.
    """

    finding_id:      int
    file:            Optional[FileRead] = None
    linked_flow_ids: List[int]


class BrowserProof(ReadSchema):
    """
    Whether a finding's address ran code in a browser.

    Attributes:
        proven: A dialog with text from the address opened.
        message: That text, or what happened instead.
        step: The step, with its picture and requests.
    """

    proven:  bool
    message: str
    step:    BrowserStepRead
