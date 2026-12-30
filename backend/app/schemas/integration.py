"""
Slack and Linear (`docs/design/integrations.md`): connecting them,
choosing where they may be asked, what they were asked, and Linear issues
made from findings.
"""

from typing import Dict, List, Literal, Optional

from pydantic import Field, SecretStr

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.tracker import TicketRead


IntegrationKind = Literal['slack', 'linear']

IntegrationState = Literal['not_connected', 'paused', 'needs_places', 'needs_model', 'connecting', 'listening', 'error']

IntegrationErrorCode = Literal['token_rejected', 'missing_scope', 'network', 'rate_limited', 'other']

QuestionState = Literal['answering', 'answered', 'refused', 'failed']


class IntegrationPlace(ReadSchema):
    """
    A Slack channel or a Linear team.

    `member` is false for a Slack channel the app was not invited to: it
    hears nothing there.
    """

    id:      str
    name:    str
    private: bool = False
    member:  bool = True


class SlackConnect(Schema):
    """
    `bot_token` starts with `xoxb-`, `app_token` with `xapp-`.

    `confirm_sharing` states that the user agrees that questions, and what
    Phantom knows about them, go to Slack and to the chosen model.
    """

    bot_token:       SecretStr = Field(min_length=10, max_length=500)
    app_token:       SecretStr = Field(min_length=10, max_length=500)
    provider_id:     Optional[int] = None
    confirm_sharing: bool = False


class LinearConnect(Schema):
    """
    `api_key` is a personal API key (`lin_api_...`), whose owner is then
    the author of what Phantom writes, or the token of an OAuth app.
    """

    api_key:         SecretStr = Field(min_length=10, max_length=500)
    provider_id:     Optional[int] = None
    confirm_sharing: bool = False


class IntegrationUpdate(Schema):
    """
    What to change; a field that is left out stays as it is.

    `place_ids` replaces the list of channels or teams Phantom answers in.
    `default_place_id` is the one offered first, for Linear the team new
    issues go to; it must be among the allowed ones and is cleared with
    its place. `link_base_url` is where the people who read the answers can open this
    Phantom; without it answers carry no links.
    """

    place_ids:        Optional[List[str]] = Field(default=None, max_length=100)
    default_place_id: Optional[str] = Field(default=None, max_length=64)
    provider_id:      Optional[int] = None
    paused:           Optional[bool] = None
    link_base_url:    Optional[str] = Field(default=None, max_length=300)


class IntegrationRead(ReadSchema):
    """
    A service and its state. Its tokens are never returned, only the last
    four characters of the main one.

    - `not_connected`: nothing is stored, nothing is sent.
    - `needs_places`, `needs_model`: connected, but it answers nobody yet.
    - `connecting`, `listening`, `error`: `error` says what is wrong and
      Phantom keeps trying. `error_code` is the same for a program:
      `token_rejected` needs new tokens, `missing_scope` a change of the
      app, the others may pass by themselves.
    """

    kind:             IntegrationKind
    state:            IntegrationState
    connected:        bool = False
    paused:           bool = False
    account:          Optional[str] = None
    acts_as:          Optional[str] = None
    token_hint:       Optional[str] = None
    places:           List[IntegrationPlace] = Field(default_factory=list)
    default_place_id: Optional[str] = None
    provider_id:      Optional[int] = None
    link_base_url:    Optional[str] = None
    error:            Optional[str] = None
    error_code:       Optional[IntegrationErrorCode] = None
    connected_at:     Optional[UTCDateTime] = None
    last_question_at: Optional[UTCDateTime] = None


class IntegrationTest(ReadSchema):
    """
    Whether the service accepts the stored credentials now.
    """

    ok:         bool
    message:    str
    error_code: Optional[IntegrationErrorCode] = None


class IntegrationSetup(ReadSchema):
    """
    What the user creates at the service before connecting.

    - `create_url`: where.
    - `manifest`: for Slack, the app manifest (JSON) to paste there. It
      holds the scopes, the event, the command and Socket Mode.
    - `scopes`: what the bot token, or the Linear key, must allow.
    - `app_token_scope`: for Slack, the scope of the app-level token, which
      a manifest cannot create.
    - `command`: Slack's slash command.
    - `priorities`: for Linear, the priority an issue gets by severity.
    """

    kind:            IntegrationKind
    create_url:      str
    scopes:          List[str]
    manifest:        Optional[str] = None
    app_token_scope: Optional[str] = None
    command:         Optional[str] = None
    priorities:      Dict[str, int] = Field(default_factory=dict)


class IntegrationQuestionRead(ReadSchema):
    """
    A question that was asked and what left Phantom as the answer.
    """

    id:              int
    kind:            IntegrationKind
    state:           QuestionState
    place_name:      str
    asker:           str
    private:         bool
    question:        str
    answer:          Optional[str] = None
    reason:          Optional[str] = None
    finding_ids:     List[int] = Field(default_factory=list)
    conversation_id: Optional[int] = None
    created_at:      UTCDateTime
    answered_at:     Optional[UTCDateTime] = None


class LinearIssueDraft(ReadSchema):
    """
    The issue to review: credentials masked, nothing sent. `existing` are
    the issues already made from the finding. `priority` is Linear's: 0
    none, 1 urgent, 2 high, 3 medium, 4 low.
    """

    finding_id:  int
    team_id:     str
    title:       str
    description: str
    priority:    int
    existing:    List[TicketRead] = Field(default_factory=list)


class LinearIssueCreate(Schema):
    """
    The reviewed issue.
    """

    finding_id:  int
    team_id:     str = Field(min_length=1, max_length=64)
    title:       str = Field(min_length=1, max_length=250)
    description: str = Field(max_length=60_000)
    priority:    int = Field(default=0, ge=0, le=4)
