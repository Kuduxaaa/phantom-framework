import enum
import hashlib

from typing import Optional

from sqlalchemy import (
    Boolean,
    Column,
    Enum as SaEnum,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    false,
)

from sqlalchemy.orm import relationship, backref
from sqlalchemy.types import TypeDecorator

from app.core.scope_patterns import netloc
from app.core.wire_text import storable_pairs
from app.models.base import BaseModel
from app.models.flow_blob import FlowBlob


class FlowSource(str, enum.Enum):
    """
    How a flow entered the history.

    PROXY flows were captured by the intercepting proxy; REPLAY flows were
    sent from the workstation's replay tool; IMPORT flows were read from a
    HAR file (`docs/guides/proxy/har.md`); INTRUDER flows are attack results a user
    saved to history (`docs/guides/intruder.md`); SCAN flows are requests a
    scan sent, recorded when the scan asks for it (`docs/guides/scans.md`).
    """

    PROXY    = 'proxy'
    REPLAY   = 'replay'
    IMPORT   = 'import'
    INTRUDER = 'intruder'
    SCAN     = 'scan'


class FlowKind(str, enum.Enum):
    """
    What a flow recorded.

    HTTP flows are request/response exchanges; WEBSOCKET flows are the
    upgrade handshake of a WebSocket session, whose messages are stored in
    `ws_frames` with a summary in `ws_sessions` (`docs/guides/proxy/websocket.md`).
    Stored as the value, so the column needs no database enum type.
    """

    HTTP      = 'http'
    WEBSOCKET = 'websocket'


class HeaderPairs(TypeDecorator):
    """
    Header pairs as JSON. Rows written before undecodable bytes were
    handled hold lone surrogates; they are made readable on the way out.
    """

    impl = JSON
    cache_ok = True

    def process_result_value(self, value, _dialect):
        return storable_pairs(value) if value else value


class ProxyFlow(BaseModel):
    """
    One HTTP request/response exchange in a vault's history.

    Bodies are stored as raw bytes, truncated to the configured body limit;
    the `*_truncated` flags record when that happened. They live apart from
    the flow, once per content, in `flow_blobs` (`FlowBlob`): the flow keeps
    their SHA-256 (`request_sha`, `response_sha`), and `request_body` /
    `response_body` read and write them as before. A body set on a flow is
    stored when the session flushes (`repositories/flow_blobs.py`). Headers are stored as
    ordered lists of [name, value] pairs so duplicates (Set-Cookie) survive.
    `intercepted` and `edited` record that a side of the exchange was held in
    intercept and edited before it was sent; the stored messages are always
    the ones that were actually sent. `import_batch` names the HAR import
    an imported flow came from. Retention prunes by `created_at` per vault
    (`ix_flow_vault_created`, `docs/guides/proxy/capture.md`). `kind` is 'websocket' for
    the handshake of a WebSocket session; its frames go with the flow
    (ON DELETE CASCADE).
    """

    __tablename__ = 'proxy_flows'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False, index=True)
    vault = relationship('Vault', backref=backref('proxy_flows', cascade='all, delete-orphan', passive_deletes=True))

    source = Column(SaEnum(FlowSource), default=FlowSource.PROXY, nullable=False)

    method = Column(String(16), nullable=False)
    scheme = Column(String(8), nullable=False)
    host = Column(String(255), nullable=False, index=True)
    port = Column(Integer, nullable=False)
    path = Column(Text, nullable=False)
    query = Column(Text, nullable=True)
    http_version = Column(String(16), nullable=True)

    request_headers = Column(HeaderPairs, default=lambda: [])
    request_sha = Column(String(64), nullable=True, index=True)
    request_size = Column(Integer, default=0)
    request_truncated = Column(Boolean, default=False)

    status_code = Column(Integer, nullable=True, index=True)
    response_headers = Column(HeaderPairs, default=lambda: [])
    response_sha = Column(String(64), nullable=True, index=True)
    response_size = Column(Integer, default=0)
    response_truncated = Column(Boolean, default=False)
    mime_type = Column(String(255), nullable=True)

    duration_ms = Column(Integer, nullable=True)
    in_scope = Column(Boolean, default=False, nullable=False, index=True)
    error = Column(Text, nullable=True)

    intercepted = Column(Boolean, default=False, server_default=false(), nullable=False)
    edited = Column(Boolean, default=False, server_default=false(), nullable=False)

    import_batch = Column(String(32), nullable=True)
    session_label = Column(String(64), nullable=True)

    kind = Column(String(16), default=FlowKind.HTTP.value, server_default=FlowKind.HTTP.value, nullable=False)

    request_blob = relationship(FlowBlob, primaryjoin='foreign(ProxyFlow.request_sha) == FlowBlob.sha256', viewonly=True, lazy='selectin')
    response_blob = relationship(FlowBlob, primaryjoin='foreign(ProxyFlow.response_sha) == FlowBlob.sha256', viewonly=True, lazy='selectin')

    def _body(self, side: str) -> Optional[bytes]:
        """
        A side's body: the one set on this object and not yet stored, else
        the stored one.
        """

        pending = self.__dict__.get(f'_pending_{side}')

        if pending is not None:
            return pending or None

        blob = self.__dict__.get(f'{side}_blob')

        if blob is None and getattr(self, f'{side}_sha') is not None:
            blob = getattr(self, f'{side}_blob')

        return blob.data if blob is not None else None

    def _set_body(self, side: str, data: Optional[bytes]) -> None:
        """
        Set a side's body; it is stored when the session flushes.
        """

        data = bytes(data) if data else b''
        self.__dict__[f'_pending_{side}'] = data
        setattr(self, f'{side}_sha', hashlib.sha256(data).hexdigest() if data else None)

    @property
    def request_body(self) -> Optional[bytes]:
        return self._body('request')

    @request_body.setter
    def request_body(self, data: Optional[bytes]) -> None:
        self._set_body('request', data)

    @property
    def response_body(self) -> Optional[bytes]:
        return self._body('response')

    @response_body.setter
    def response_body(self, data: Optional[bytes]) -> None:
        self._set_body('response', data)

    __table_args__ = (
        Index('ix_flow_vault_id_desc', 'vault_id', 'id'),
        Index('ix_flow_vault_created', 'vault_id', 'created_at'),
        Index('ix_flow_vault_label', 'vault_id', 'session_label'),
        {'sqlite_autoincrement': True},
    )

    def __repr__(self) -> str:
        """
        Text representation of a flow.
        """

        return f'<ProxyFlow {self.method} {self.scheme}://{self.host}{self.path} -> {self.status_code}>'

    @property
    def url(self) -> str:
        """
        Full request URL.

        Returns:
            Absolute URL including non-default port and query string.
        """

        query = f'?{self.query}' if self.query else ''
        path = self.path if self.path.startswith('/') else f'/{self.path}'

        return f'{self.scheme}://{netloc(self.scheme, self.host, self.port)}{path}{query}'
