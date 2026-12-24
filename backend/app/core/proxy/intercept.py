"""
Interception primitives.

Pure types shared by the proxy handler and the runtime: the editable
messages a held exchange exposes, the decision that releases it, and the
InterceptQueue that parks exchanges on asyncio futures until a decision
arrives or the hold timeout expires.

A held exchange only suspends the task relaying its own connection; every
other connection keeps flowing. A held item is resolved exactly once: by a
user decision, by a bulk release, by the hold timeout (forwarded unchanged)
or by its connection going away.

The module has no knowledge of storage, workspace or the API.
"""

import asyncio
import itertools
import logging

from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, List, Literal, Optional, Protocol, Set, Union

from app.core.proxy.capture import Headers
from app.core.proxy.constants import DECIDED_MEMORY, HOLD_TIMEOUT


logger = logging.getLogger('ph-proxy.intercept')


Direction = Literal['request', 'response']

BLOCKED = 'Blocked by strict scope after the request was changed'

DROPPED = 'Dropped in intercept'


class Action(str, Enum):
    """
    What happens to a held message.
    """

    FORWARD = 'forward'
    DROP    = 'drop'


class ReleaseReason(str, Enum):
    """
    Why a held message was released.

    FILTERED is never announced: it marks a message the filter rules did
    not select, which was forwarded without being held. SCOPE is not either:
    strict scope refuses what the message was changed into.
    """

    USER      = 'user'
    RELEASE   = 'release'
    DISABLED  = 'disabled'
    TIMEOUT   = 'timeout'
    STOPPED   = 'stopped'
    CANCELLED = 'cancelled'
    FILTERED  = 'filtered'
    SCOPE     = 'scope'


@dataclass
class RequestMessage:
    """
    An editable HTTP request.

    Attributes:
        method: HTTP method.
        url: Absolute request URL.
        http_version: Protocol version string, e.g. 'HTTP/1.1'.
        headers: Ordered header pairs, duplicates kept.
        body: Body bytes without transfer framing (content codings kept).
        body_complete: False when the body exceeds the body limit; `body`
            then holds only its first part and cannot be edited.
    """

    method:        str
    url:           str
    http_version:  Optional[str]
    headers:       Headers
    body:          bytes = b''
    body_complete: bool = True


@dataclass
class ResponseMessage:
    """
    An editable HTTP response.

    Attributes:
        status_code: Status code.
        reason: Reason phrase.
        http_version: Protocol version string.
        headers: Ordered header pairs, duplicates kept.
        body: Body bytes without transfer framing (content codings kept).
        body_complete: False when the body exceeds the body limit.
    """

    status_code:   int
    reason:        str
    http_version:  Optional[str]
    headers:       Headers
    body:          bytes = b''
    body_complete: bool = True


Message = Union[RequestMessage, ResponseMessage]


@dataclass(frozen=True)
class FlowContext:
    """
    Where a held exchange is going.

    Attributes:
        scheme: http or https.
        host: Upstream host.
        port: Upstream port.
        in_scope: Whether the host is in the capture workspace's scope.
        tunnel: True inside a CONNECT tunnel, where the upstream connection
            is fixed and the URL origin cannot be changed.
    """

    scheme:   str
    host:     str
    port:     int
    in_scope: bool
    tunnel:   bool


@dataclass(frozen=True)
class InterceptPlan:
    """
    Which sides of one exchange are read whole before they are relayed.

    A side is read whole to be held in the intercept, rewritten by match
    and replace rules, or both; `hold_requests` and `hold_responses` say
    whether the intercept may hold it once it is read.

    Attributes:
        requests: Read the request whole before it is sent upstream.
        responses: Read the response whole before it is returned to the
            client.
        context: Flow context shared by both sides.
        hold_requests: The intercept may hold the request.
        hold_responses: The intercept may hold the response.
    """

    requests:       bool
    responses:      bool
    context:        FlowContext
    hold_requests:  bool = True
    hold_responses: bool = True


@dataclass(frozen=True)
class Decision:
    """
    How a held message is released.

    Attributes:
        action: Forward or drop.
        reason: Who or what released it.
        message: Replacement message when it was edited, None to send the
            original unchanged.
    """

    action:  Action
    reason:  ReleaseReason
    message: Optional[Message] = None

    @property
    def edited(self) -> bool:
        """
        Whether a replacement message is sent.

        Returns:
            True when the message was edited.
        """

        return self.message is not None


@dataclass
class HeldItem:
    """
    A message waiting for a decision.

    Attributes:
        id: Queue-unique identifier.
        direction: 'request' or 'response'.
        context: Flow context.
        request: The request (for a response item: as it was sent).
        response: The held response, None for request items.
        created_at: When the message was held (UTC).
        expires_at: When it is forwarded unchanged if nobody decides.
        future: Resolved with the Decision.
    """

    id:         int
    direction:  Direction
    context:    FlowContext
    request:    RequestMessage
    response:   Optional[ResponseMessage]
    created_at: datetime
    expires_at: datetime
    future:     asyncio.Future = field(repr=False)

    @property
    def message(self) -> Message:
        """
        The message this item holds.

        Returns:
            The response for response items, otherwise the request.
        """

        if self.direction == 'response' and self.response is not None:
            return self.response

        return self.request


class InterceptObserver(Protocol):
    """
    Receiver of queue notifications.
    """

    async def held(self, item: HeldItem) -> None:
        """
        A message was held.

        Args:
            item: The new item.
        """

    async def released(self, item: HeldItem, decision: Decision) -> None:
        """
        A held message was released.

        Args:
            item: The released item.
            decision: How it was released.
        """


class Interceptor(Protocol):
    """
    What the proxy handler asks before relaying a message.
    """

    async def refuses(self, host: str, port: int, url: Optional[str] = None) -> bool:
        """
        Whether strict scope refuses a request to the host on the port,
        judged by its whole address when `url` is known.
        """

    async def plan(self, scheme: str, host: str, port: int, tunnel: bool, url: Optional[str] = None) -> Optional[InterceptPlan]:
        """
        Decide which sides of a new exchange are held.

        Args:
            scheme: http or https.
            host: Upstream host.
            port: Upstream port.
            tunnel: Whether the exchange runs inside a CONNECT tunnel.
            url: Its whole address.

        Returns:
            A plan, or None when nothing is held.
        """

    def selects(
        self,
        direction: Direction,
        plan:      InterceptPlan,
        request:   RequestMessage,
        response:  Optional[ResponseMessage] = None,
    ) -> bool:
        """
        Decide, once the message is read, whether a planned side is held.

        The plan only knows the destination; filter rules also look at the
        start line, headers and body.

        Args:
            direction: Which message would be held.
            plan: Plan of the exchange.
            request: The request.
            response: The response, for response items.

        Returns:
            True to hold it, False to forward it without holding.
        """

    def rewrite(
        self,
        direction: Direction,
        plan:      InterceptPlan,
        request:   RequestMessage,
        response:  Optional[ResponseMessage] = None,
    ) -> Optional[Message]:
        """
        Apply the match and replace rules to a read message.

        Args:
            direction: Which message was read.
            plan: Plan of the exchange.
            request: The request.
            response: The response, for response items.

        Returns:
            The rewritten message, or None when nothing changed.
        """

    async def hold(
        self,
        direction: Direction,
        plan:      InterceptPlan,
        request:   RequestMessage,
        response:  Optional[ResponseMessage] = None,
    ) -> Decision:
        """
        Hold a message until it is released.

        Args:
            direction: Which message is held.
            plan: Plan of the exchange.
            request: The request.
            response: The response, for response items.

        Returns:
            The decision.
        """


class InterceptQueue:
    """
    Held messages, each parked on its own future.

    Attributes:
        timeout: Seconds after which a held message is forwarded unchanged.
    """

    def __init__(self, timeout: float = HOLD_TIMEOUT, observer: Optional[InterceptObserver] = None):
        self.timeout = timeout

        self._observer = observer
        self._ids = itertools.count(1)
        self._held: Dict[int, HeldItem] = {}
        self._decided: OrderedDict[int, Decision] = OrderedDict()
        self._tasks: Set[asyncio.Task] = set()

    def items(self) -> List[HeldItem]:
        """
        Held items, oldest first.

        Returns:
            Items waiting for a decision.
        """

        return list(self._held.values())

    def get(self, item_id: int) -> Optional[HeldItem]:
        """
        A held item by id.

        Args:
            item_id: Item identifier.

        Returns:
            The item, or None when it is not held.
        """

        return self._held.get(item_id)

    def decided(self, item_id: int) -> Optional[Decision]:
        """
        The decision of a recently released item.

        Args:
            item_id: Item identifier.

        Returns:
            Its decision, or None when the id is unknown or forgotten.
        """

        return self._decided.get(item_id)

    def __len__(self) -> int:
        """
        Number of held items.

        Returns:
            Count.
        """

        return len(self._held)

    async def hold(
        self,
        direction: Direction,
        context:   FlowContext,
        request:   RequestMessage,
        response:  Optional[ResponseMessage] = None,
    ) -> Decision:
        """
        Park a message until a decision arrives or the timeout expires.

        Args:
            direction: Which message is held.
            context: Flow context.
            request: The request.
            response: The response, for response items.

        Returns:
            The decision; a timeout forwards the message unchanged.

        Raises:
            asyncio.CancelledError: If the relaying task is cancelled; the
                item is released with reason 'cancelled'.
        """

        now = datetime.now(timezone.utc)

        item = HeldItem(
            id         = next(self._ids),
            direction  = direction,
            context    = context,
            request    = request,
            response   = response,
            created_at = now,
            expires_at = now + timedelta(seconds=self.timeout),
            future     = asyncio.get_running_loop().create_future(),
        )

        self._held[item.id] = item

        try:
            await self._notify('held', item)

            return await asyncio.wait_for(asyncio.shield(item.future), self.timeout)

        except asyncio.TimeoutError:
            await self.decide(item.id, Decision(Action.FORWARD, ReleaseReason.TIMEOUT))

            return item.future.result()

        except asyncio.CancelledError:
            if item.id in self._held:
                self._settle(item, Decision(Action.DROP, ReleaseReason.CANCELLED))
                self._schedule('released', item, item.future.result())

            raise

    async def decide(self, item_id: int, decision: Decision) -> Optional[HeldItem]:
        """
        Release a held item.

        Args:
            item_id: Item identifier.
            decision: How to release it.

        Returns:
            The released item, or None when it was not held.
        """

        item = self._held.get(item_id)

        if item is None:
            return None

        self._settle(item, decision)
        await self._notify('released', item, decision)

        return item

    async def release(self, reason: ReleaseReason, direction: Optional[Direction] = None) -> int:
        """
        Forward held items unchanged.

        Args:
            reason: Why they are released.
            direction: Only release items of this direction.

        Returns:
            Number of released items.
        """

        released = 0

        for item in self.items():
            if direction is not None and item.direction != direction:
                continue

            if await self.decide(item.id, Decision(Action.FORWARD, reason)) is not None:
                released += 1

        return released

    def _settle(self, item: HeldItem, decision: Decision) -> None:
        """
        Remove an item and resolve its future.

        Args:
            item: Held item.
            decision: Its decision.
        """

        self._held.pop(item.id, None)
        self._decided[item.id] = decision

        while len(self._decided) > DECIDED_MEMORY:
            self._decided.popitem(last=False)

        if not item.future.done():
            item.future.set_result(decision)

    async def _notify(self, event: str, item: HeldItem, decision: Optional[Decision] = None) -> None:
        """
        Call the observer; its failures never reach the proxy.

        Args:
            event: 'held' or 'released'.
            item: Affected item.
            decision: Decision, for 'released'.
        """

        if self._observer is None:
            return

        try:
            if event == 'held':
                await self._observer.held(item)

            else:
                await self._observer.released(item, decision)

        except Exception:
            logger.exception('Intercept observer failed on %s', event)

    def _schedule(self, event: str, item: HeldItem, decision: Decision) -> None:
        """
        Notify the observer from a context that cannot await (cancellation).

        Args:
            event: 'released'.
            item: Affected item.
            decision: Its decision.
        """

        try:
            task = asyncio.get_running_loop().create_task(self._notify(event, item, decision))

        except RuntimeError:
            return

        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
