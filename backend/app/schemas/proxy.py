"""
Proxy and HTTP history schemas.
"""

from typing import Annotated, List, Literal, Optional, Tuple

from pydantic import Field, StringConstraints

from app.models import FlowSource
from app.schemas.annotations.fields import BatchIds
from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.websocket import WsSessionSummary


Method = Annotated[str, StringConstraints(min_length=1, max_length=16, pattern=r'^[A-Za-z]+$')]

HeaderPair = Tuple[
    Annotated[str, StringConstraints(min_length=1, max_length=256)],
    Annotated[str, StringConstraints(max_length=8192)],
]


class FlowSummary(ReadSchema):
    """
    One row of HTTP history.

    `intercepted` is True when a side of the exchange was held in intercept,
    `edited` when a held side was changed before it was sent. `bookmarked`
    and `tag_ids` come from the flow's annotation (`docs/guides/annotations.md`),
    read for a whole page in one query. `import_batch` names the HAR import
    an imported flow (`source: import`) came from. `kind` is 'websocket'
    for a WebSocket handshake; `websocket` then summarises its session
    (`docs/guides/proxy/websocket.md`) where the history loads it.
    """

    id:            int
    vault_id:      int
    source:        FlowSource
    method:        str
    scheme:        str
    host:          str
    port:          int
    path:          str
    query:         Optional[str] = None
    status_code:   Optional[int] = None
    response_size: int = 0
    mime_type:     Optional[str] = None
    duration_ms:   Optional[int] = None
    in_scope:      bool
    error:         Optional[str] = None
    intercepted:   bool = False
    edited:        bool = False
    import_batch:  Optional[str] = None
    session_label: Optional[str] = None
    kind:          Literal['http', 'websocket'] = 'http'
    websocket:     Optional[WsSessionSummary] = None
    bookmarked:    bool = False
    tag_ids:       List[int] = Field(default_factory=list)
    created_at:    Optional[UTCDateTime] = None


BodyKind = Literal['text', 'image', 'binary']

BodyPart = Literal['request', 'response']


class MessageBody(ReadSchema):
    """
    A request or response body prepared for display.

    `content` holds the body with its content codings removed when that was
    possible. Text is returned as UTF-8, everything else as base64. SVG is
    reported as kind 'image' (it can be previewed) but its content is UTF-8
    text, so it can also be shown as source.

    Attributes:
        encoding: Representation of `content`.
        content: Body for display.
        size: Original size on the wire.
        truncated: Storage kept only the first part of the body.
        mime: Media type from Content-Type, or sniffed when it is missing.
        kind: How to display the body: text, image preview or hex view.
        content_encoding: Original Content-Encoding header value.
        decoded: True when a content coding was removed.
        decoded_truncated: The decoded content is incomplete, because the
            decode cap was reached or the stored bytes were truncated.
    """

    encoding:          Literal['utf-8', 'base64']
    content:           str
    size:              int
    truncated:         bool
    mime:              Optional[str] = None
    kind:              Optional[BodyKind] = None
    content_encoding:  Optional[str] = None
    decoded:           bool = False
    decoded_truncated: bool = False


class FlowDetail(FlowSummary):
    """
    Full request/response exchange, with the note of its annotation.
    """

    note:             Optional[str] = None
    url:              str
    http_version:     Optional[str] = None
    request_headers:  List[Tuple[str, str]] = Field(default_factory=list)
    request_body:     Optional[MessageBody] = None
    response_headers: List[Tuple[str, str]] = Field(default_factory=list)
    response_body:    Optional[MessageBody] = None


class HostSummary(ReadSchema):
    """
    A host seen in history with its request count.
    """

    host:     str
    in_scope: bool
    count:    int


class ReplayRequest(Schema):
    """
    A request to send from the replay tool.
    """

    method:  Method
    url:     Annotated[str, StringConstraints(min_length=1, max_length=8192)]
    headers: List[HeaderPair] = Field(default_factory=list, max_length=200)
    body:    Optional[Annotated[str, StringConstraints(max_length=10_000_000, strip_whitespace=False)]] = None
    timeout: int = Field(default=30, ge=1, le=300)


class ProxyStatus(ReadSchema):
    """
    Runtime state of the intercepting proxy.

    Attributes:
        running: Whether the listener is active.
        host: Address users configure in their browser (advertised address,
            or 127.0.0.1 when bound to all interfaces).
        port: Port users configure.
        bind_host: Address the listener actually binds to.
        bind_port: Port the listener actually binds to.
        vault_id: Vault receiving captured traffic.
        ca_cert_url: Download URL of the interception CA.
        error: Last start failure.
        intercepting: The intercept switch is on (messages are held only
            while the listener runs).
        held: Number of messages waiting for a decision.
        skipped: Exchanges relayed but not recorded by the capture filter
            since the backend started (`docs/guides/proxy/capture.md`).
        session_label: Label stored on every flow captured now, naming the
            account or role the browser is signed in as; None for none.
    """

    running:      bool
    host:         str
    port:         int
    bind_host:    str
    bind_port:    int
    vault_id:     Optional[int] = None
    ca_cert_url:  str
    error:        Optional[str] = None
    intercepting: bool = False
    held:         int = 0
    skipped:      int = 0
    session_label: Optional[str] = None


class SessionLabelUpdate(Schema):
    """
    The session label for traffic captured from now on; null or blank
    clears it.
    """

    label: Optional[Annotated[str, StringConstraints(max_length=64, strip_whitespace=True, pattern=r'^[^\x00-\x1f]*$')]] = None


class ProxyInterface(ReadSchema):
    """
    A local address the proxy listener can bind to.
    """

    address: str
    label:   str


class ProxyListenSettings(ReadSchema):
    """
    Listener configuration and the addresses it may use.

    Attributes:
        host: Configured bind address.
        port: Configured bind port.
        configurable: False when the deployment fixes the bind address
            (PROXY_ADVERTISE_HOST is set, as in Docker).
        exposed: True when the bind address is reachable from other
            machines (all interfaces or a LAN address). Anyone who can
            reach an exposed MITM proxy can relay traffic through it.
        interfaces: Addresses offered for binding.
        advertise_host: Fixed address users configure, if any.
        advertise_port: Fixed port users configure, if any.
        proxy_user: User other machines authenticate with while the
            chosen address is exposed.
        proxy_password: Their password; never shown to agents.
    """

    host:           str
    port:           int
    configurable:   bool
    exposed:        bool
    interfaces:     List[ProxyInterface]
    advertise_host: Optional[str] = None
    advertise_port: Optional[int] = None
    proxy_user:     Optional[str] = None
    proxy_password: Optional[str] = None


class ProxyListenUpdate(Schema):
    """
    New listener address.
    """

    host: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    port: int = Field(ge=1, le=65535)


class ProxyControl(Schema):
    """
    Payload for starting the proxy or switching its capture vault.
    """

    vault_id: int


class FlowDeleteRequest(Schema):
    """
    Flows to delete from a vault's history (at most 1000, repeats dropped).
    """

    ids: BatchIds


class FlowDeleteResult(ReadSchema):
    """
    What a flow delete removed.

    Attributes:
        deleted: Number of deleted flows.
        ids: Their ids, ascending; ids of other vaults or unknown ids are
            not listed.
        kept: Requested ids that are evidence of a finding, not deleted.
    """

    deleted: int
    ids:     List[int]
    kept:    List[int] = []


class FlowClearResult(ReadSchema):
    """
    What clearing the history removed.

    Attributes:
        deleted: Number of deleted flows.
        kept: Number of flows kept because they are evidence of a finding.
    """

    deleted: int
    kept:    int = 0


class ProxyCaInfo(ReadSchema):
    """
    The interception CA as the interface shows it.

    Attributes:
        subject: Common name.
        fingerprint: SHA-256 of the certificate, colon-separated hex, to
            compare with what a browser shows.
        not_before: Start of validity.
        not_after: End of validity.
        has_key_identifier: The certificate carries a Subject Key
            Identifier.
        renew: Why the CA should be regenerated, or None.
    """

    subject:            str
    fingerprint:        str
    not_before:         UTCDateTime
    not_after:          UTCDateTime
    has_key_identifier: bool
    renew:              Optional[str] = None
