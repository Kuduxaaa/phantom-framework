"""
Out-of-band interactions (`docs/guides/oob.md`).

A blind vulnerability (SSRF, XXE, command injection) shows itself only
when the target calls somewhere else. Phantom hands out callback URLs on
its own public address, `{public}/api/v1/oob/{token}`, and records every
HTTP request that reaches one. A token is minted for a signature run or
by the user in the OOB tool; requests to tokens Phantom never minted are
answered but not kept, so the public endpoint cannot be used to fill the
store.

The store lives in memory: tokens expire after TOKEN_TTL, each keeps at
most MAX_PER_TOKEN interactions, and at most MAX_TOKENS tokens are open.
Bodies are cut at MAX_BODY bytes. Only HTTP callbacks are recorded; DNS
callbacks would need a zone delegated to Phantom.
"""

import asyncio
import secrets
import time

from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlsplit


TOKEN_TTL = 3 * 3600
MAX_TOKENS = 5000
MAX_PER_TOKEN = 50
MAX_BODY = 8 * 1024
TOKEN_BYTES = 12

SETTING = 'oob.address'

NO_ADDRESS = 'No address for callbacks is set; the user sets it in Proxy > Callbacks'


def valid_address(value: str) -> str:
    """
    An address callbacks can arrive at, without a trailing slash.

    Raises:
        ValueError: It is not a plain http(s) address.
    """

    parts = urlsplit(value.strip())

    if parts.scheme not in ('http', 'https') or not parts.hostname or parts.query or parts.fragment or parts.username or (parts.port == 0):
        raise ValueError('Give an http or https address targets can reach, such as https://callbacks.example.com')

    return value.strip().rstrip('/')


@dataclass(frozen=True)
class Interaction:
    """
    One request that reached a callback URL.

    Attributes:
        token: The token it was sent to.
        protocol: 'http' or 'https' as Phantom received it.
        method: Request method.
        path: Path after the token, with the query.
        headers: Request headers.
        body: First MAX_BODY bytes of the body, as text.
        remote: Address the request came from.
        at: Unix time it arrived.
    """

    token:    str
    protocol: str
    method:   str
    path:     str
    headers:  Tuple[Tuple[str, str], ...]
    body:     str
    remote:   str
    at:       float

    def raw(self) -> str:
        """
        The request as text, for matchers on `interactsh_request`.
        """

        head = '\r\n'.join(f'{name}: {value}' for name, value in self.headers)

        return f'{self.method} {self.path} HTTP/1.1\r\n{head}\r\n\r\n{self.body}'


@dataclass
class TokenEntry:
    label:        str
    created:      float
    interactions: List[Interaction] = field(default_factory=list)


class OobStore:
    """
    Minted tokens and the interactions they received.
    """

    def __init__(self, public_url: Optional[str]):
        self.default_url = public_url.rstrip('/') if public_url else None
        self.public_url = self.default_url
        self._tokens: 'OrderedDict[str, TokenEntry]' = OrderedDict()
        self._waiters: Dict[str, List[asyncio.Event]] = {}

    def use(self, address: Optional[str]) -> None:
        """
        Hand out URLs on a saved address, or on the one Phantom was started
        with when it is None. URLs already handed out keep working.
        """

        self.public_url = address.rstrip('/') if address else self.default_url

    @property
    def available(self) -> bool:
        """
        Whether callbacks can reach Phantom (a public address is set).
        """

        return self.public_url is not None

    def mint(self, label: str = '') -> str:
        """
        A new token.
        """

        self._expire()

        while len(self._tokens) >= MAX_TOKENS:
            self._tokens.popitem(last=False)

        token = secrets.token_hex(TOKEN_BYTES)
        self._tokens[token] = TokenEntry(label=label[:120], created=time.time())

        return token

    def url(self, token: str) -> str:
        """
        The callback URL of a token.

        Raises:
            RuntimeError: No public address is set.
        """

        if self.public_url is None:
            raise RuntimeError(NO_ADDRESS)

        return f'{self.public_url}/api/v1/oob/{token}'

    def host_form(self, token: str) -> str:
        """
        The callback URL without its scheme, as signatures expect
        `{{interactsh-url}}` (they write `http://{{interactsh-url}}`).
        """

        return self.url(token).split('://', 1)[1]

    def known(self, token: str) -> bool:
        self._expire()

        return token in self._tokens

    def record(self, interaction: Interaction) -> bool:
        """
        Keep an interaction for a minted token.

        Returns:
            False when the token is unknown or full.
        """

        entry = self._tokens.get(interaction.token)

        if entry is None or len(entry.interactions) >= MAX_PER_TOKEN:
            return False

        entry.interactions.append(interaction)

        for event in self._waiters.pop(interaction.token, []):
            event.set()

        return True

    def interactions(self, token: str) -> List[Interaction]:
        entry = self._tokens.get(token)

        return list(entry.interactions) if entry is not None else []

    def tokens(self) -> List[Tuple[str, TokenEntry]]:
        self._expire()

        return list(self._tokens.items())

    def forget(self, token: str) -> None:
        self._tokens.pop(token, None)

    async def wait(self, token: str, seconds: float, after: int = 0) -> List[Interaction]:
        """
        The token's interactions, waiting up to `seconds` for one more
        than the `after` it already had.
        """

        if len(self.interactions(token)) > after or seconds <= 0:
            return self.interactions(token)

        event = asyncio.Event()
        self._waiters.setdefault(token, []).append(event)

        try:
            await asyncio.wait_for(event.wait(), timeout=seconds)

        except TimeoutError:
            pass

        finally:
            waiting = self._waiters.get(token)

            if waiting and event in waiting:
                waiting.remove(event)

        return self.interactions(token)

    def _expire(self) -> None:
        limit = time.time() - TOKEN_TTL

        while self._tokens:
            token, entry = next(iter(self._tokens.items()))

            if entry.created >= limit:
                break

            self._tokens.popitem(last=False)
            self._waiters.pop(token, None)
