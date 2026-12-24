"""
Capture settings of the running proxy.

The proxy and the flow writer consult the capture filter, the per-body
limit and the memory budget for every exchange, so a compiled copy is
kept in memory here: loaded from the `proxy.capture` setting when the
runtime opens and replaced as a whole when the settings change. The
per-body limit and the budget are applied to the shared `ProxySettings`
in place, so new exchanges use them at once.

Counters (skipped per reason, dropped, budget truncations) are
kept since the backend started; they are not persisted.
"""

from collections import Counter
from typing import Dict, Optional

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.capture import RECORD_ALL, STATIC_EXTENSIONS, STATIC_MIME_PREFIXES, STATIC_MIME_TYPES, CaptureFilter, CaptureSample
from app.core.capture.limits import DEFAULT_MEMORY_BUDGET, DEFAULT_WS_MAX_BYTES, DEFAULT_WS_MAX_FRAMES
from app.core.events import EventBus
from app.core.proxy.capture import CapturedExchange
from app.core.proxy.capture_budget import MemoryBudget
from app.core.proxy.config import ProxySettings
from app.core.websocket import WsLimits
from app.schemas.capture import CaptureCounters, CaptureSettings, CaptureSettingsUpdate, StaticPreset
from app.services.capture import CaptureService
from app.services.capture.filter_builder import build_filter, rule_read
from app.utils.logger import logger


STATIC_PRESET = StaticPreset(
    extensions    = sorted(STATIC_EXTENSIONS),
    mime_types    = sorted(STATIC_MIME_TYPES),
    mime_prefixes = list(STATIC_MIME_PREFIXES),
)


class CaptureRuntime:
    """
    In-memory capture filter, limits and counters.

    Attributes:
        filter: Compiled filter applied by the flow writer.
        budget: Memory budget shared by captured bodies in flight.
        saved: Settings the filter was built from.
        dropped: Exchanges lost to a full write queue.
        ws_dropped: WebSocket messages relayed but not recorded.
    """

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], bus: EventBus, settings: ProxySettings):
        self._session_factory = session_factory
        self._bus = bus
        self._settings = settings
        self._default_body_limit = settings.body_limit

        self.filter: CaptureFilter = RECORD_ALL
        self.budget = MemoryBudget(DEFAULT_MEMORY_BUDGET)
        self.saved = CaptureSettingsUpdate()
        self.dropped = 0
        self.ws_dropped = 0
        self.session_label: Optional[str] = None

        self._skipped: Counter = Counter()

        settings.budget = self.budget

    async def load(self) -> None:
        """
        Load the saved settings; everything is recorded if they cannot be
        read.
        """

        try:
            async with self._session_factory() as session:
                saved = await CaptureService(session, self._bus).saved()

        except SQLAlchemyError:
            logger.warning('Cannot read saved capture settings; recording every exchange', exc_info=True)

            return

        self._apply(saved, build_filter(saved))

    async def configure(self, payload: CaptureSettingsUpdate) -> CaptureSettings:
        """
        Validate, persist and apply new settings.

        Exchanges already in flight keep the body limit they started
        with; the filter applies to every exchange stored from now on.

        Args:
            payload: Full replacement.

        Returns:
            Settings in effect.

        Raises:
            InvalidValueError: Naming the first bad rule.
        """

        async with self._session_factory() as session:
            saved, capture_filter = await CaptureService(session, self._bus).replace(payload)

        self._apply(saved, capture_filter)

        return self.settings()

    def _apply(self, saved: CaptureSettingsUpdate, capture_filter: CaptureFilter) -> None:
        """
        Make settings current.

        Args:
            saved: Saved settings.
            capture_filter: Their compiled filter.
        """

        self.saved = saved
        self.filter = capture_filter
        self._settings.body_limit = self.max_body_bytes
        self.budget.limit = self.memory_budget_bytes

    @property
    def max_body_bytes(self) -> int:
        """
        Bytes kept per body.

        Returns:
            The saved value, or PROXY_BODY_LIMIT.
        """

        return self.saved.max_body_bytes if self.saved.max_body_bytes is not None else self._default_body_limit

    @property
    def memory_budget_bytes(self) -> int:
        """
        Shared in-flight budget.

        Returns:
            The saved value, or the default.
        """

        return self.saved.memory_budget_bytes if self.saved.memory_budget_bytes is not None else DEFAULT_MEMORY_BUDGET

    @property
    def ws_max_frames(self) -> int:
        """
        WebSocket messages recorded per session.
        """

        return self.saved.ws_max_frames if self.saved.ws_max_frames is not None else DEFAULT_WS_MAX_FRAMES

    @property
    def ws_max_bytes(self) -> int:
        """
        WebSocket payload bytes stored per session.
        """

        return self.saved.ws_max_bytes if self.saved.ws_max_bytes is not None else DEFAULT_WS_MAX_BYTES

    def ws_limits(self) -> WsLimits:
        """
        Bounds of a new WebSocket session: the body limit per payload, the
        session caps and the shared memory budget.

        Returns:
            WsLimits.
        """

        return WsLimits(
            payload_bytes = self.max_body_bytes,
            max_frames    = self.ws_max_frames,
            max_bytes     = self.ws_max_bytes,
            budget        = self.budget,
        )

    def skips(self, exchange: CapturedExchange, in_scope: bool) -> bool:
        """
        Decide whether an exchange is left out of history, and count it.

        Args:
            exchange: Finished exchange.
            in_scope: Its host is in the workspace scope.

        Returns:
            True when the exchange is not recorded.
        """

        sample = CaptureSample(method=exchange.method, host=exchange.host, path=exchange.path, mime=exchange.mime_type)
        reason = self.filter.skip_reason(sample, in_scope, exchange.intercepted)

        if reason is None:
            return False

        self._skipped[reason] += 1

        return True

    def skipped(self) -> Dict[str, int]:
        """
        Skipped exchanges per reason since start.

        Returns:
            {reason: count}.
        """

        return dict(self._skipped)

    def counters(self) -> CaptureCounters:
        """
        Counters since start.

        Returns:
            CaptureCounters.
        """

        skipped = self.skipped()

        return CaptureCounters(
            skipped            = sum(skipped.values()),
            skipped_by_reason  = skipped,
            dropped            = self.dropped,
            buffered_bytes     = self.budget.used,
            budget_truncations = self.budget.truncations,
            ws_dropped_frames  = self.ws_dropped,
        )

    def settings(self) -> CaptureSettings:
        """
        Settings in effect.

        Returns:
            CaptureSettings.
        """

        return CaptureSettings(
            in_scope_only          = self.filter.in_scope_only,
            exclude_static         = self.filter.exclude_static,
            rules                  = [rule_read(rule) for rule in self.filter.rules],
            max_body_bytes         = self.max_body_bytes,
            memory_budget_bytes    = self.memory_budget_bytes,
            default_max_body_bytes = self._default_body_limit,
            ws_max_frames          = self.ws_max_frames,
            ws_max_bytes           = self.ws_max_bytes,
            static_preset          = STATIC_PRESET,
            counters               = self.counters(),
        )
