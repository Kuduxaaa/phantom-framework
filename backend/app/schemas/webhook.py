"""
Outgoing webhooks (`docs/guides/webhooks.md`).
"""

from typing import List, Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.common import UTCDateTime


class WebhookCreate(BaseModel):
    """
    A new webhook. `format` is Phantom's JSON, a chat message (Slack,
    Microsoft Teams and Discord incoming webhooks) or `email`: then `url`
    is `smtps://host:465` or `smtp://host:587`, `email_to` lists up to ten
    recipients and `smtp_username` / `smtp_password` sign in. `splunk` posts
    to a Splunk HTTP Event Collector (`.../services/collector/event`) with
    `auth_token`. A loopback or private address needs
    `local_confirmed`.
    """

    name:            str = Field(min_length=1, max_length=80)
    url:             str = Field(min_length=8, max_length=2000)
    format:          Literal['phantom', 'slack', 'teams', 'discord', 'email', 'splunk'] = 'phantom'
    events:          List[str] = Field(min_length=1, max_length=20)
    email_to:        Optional[List[str]] = Field(default=None, max_length=10)
    smtp_username:   Optional[str] = Field(default=None, max_length=200)
    smtp_password:   Optional[str] = Field(default=None, max_length=500)
    auth_token:      Optional[str] = Field(default=None, max_length=500)
    local_confirmed: bool = False


class WebhookUpdate(BaseModel):
    name:            Optional[str] = Field(default=None, min_length=1, max_length=80)
    url:             Optional[str] = Field(default=None, min_length=8, max_length=2000)
    format:          Optional[Literal['phantom', 'slack', 'teams', 'discord', 'email', 'splunk']] = None
    events:          Optional[List[str]] = Field(default=None, min_length=1, max_length=20)
    enabled:         Optional[bool] = None
    local_confirmed: bool = False


class WebhookRead(BaseModel):
    """
    A webhook; its secret is never returned after it is shown once.
    """

    id:         int
    name:       str
    url:        str
    mode:       Literal['remote', 'local']
    format:     Literal['phantom', 'slack', 'teams', 'discord', 'email', 'splunk'] = 'phantom'
    email_to:   Optional[List[str]] = None
    events:     List[str]
    enabled:    bool
    delivered:  int = 0
    failing:    int = 0
    created_at: UTCDateTime
    updated_at: UTCDateTime


class WebhookSecret(BaseModel):
    """
    A webhook with its signing secret, shown once (on create and rotate).
    """

    webhook: WebhookRead
    secret:  str


class WebhookEventRead(BaseModel):
    type:        str
    description: str


class DeliveryRead(BaseModel):
    """
    One delivery: `pending` (will be tried, `next_attempt_at`),
    `delivered` (a 2xx answer) or `failed` (attempts exhausted).
    """

    id:              int
    delivery_id:     str
    event:           str
    status:          Literal['pending', 'delivered', 'failed']
    attempts:        int
    response_code:   Optional[int] = None
    error:           Optional[str] = None
    next_attempt_at: Optional[UTCDateTime] = None
    delivered_at:    Optional[UTCDateTime] = None
    created_at:      UTCDateTime
    payload:         dict
