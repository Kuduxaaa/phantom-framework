"""
In-memory state of the provider runtime shared with the provider
services: the ports provider traffic may never reach, the adapter
factory, the tool registry and the turns running now.

The adapter factory and resolver are the seams tests use to run a turn
against a scripted adapter or a fake resolver; production uses the
catalog's adapters and the system resolver.
"""

import asyncio

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Optional
from urllib.parse import urlsplit

from app.agents.providers import Adapter, ProviderConfig, adapter_for
from app.agents.providers.transport import Resolver
from app.config import Settings


AdapterFactory = Callable[[str, ProviderConfig], Adapter]


@dataclass(eq=False)
class TurnHandle:
    """
    One provider turn in progress.

    Attributes:
        conversation_id: Its conversation.
        provider_id: Its provider.
        task_id: The Bridge task tracking it, once created.
        wake: Set whenever the Bridge changes (approvals, cancellation).
        job: The asyncio task running it.
        role: What the turn is for when a called agent or a scan works in it.
        answer: The text the turn ended with.
        failure: Why it ended without one.
    """

    conversation_id: int
    provider_id:     int
    task_id:         Optional[int] = None
    wake:            asyncio.Event = field(default_factory=asyncio.Event)
    job:             Optional[asyncio.Task] = None
    role:            Optional[Any] = None
    answer:          Optional[str] = None
    failure:         Optional[str] = None


@dataclass
class ProviderState:
    """
    Provider runtime state of this process.

    Attributes:
        settings: Application settings.
        proxy_port: Port the interception proxy listens on now, if known.
        adapter_factory: Builds the adapter of a provider kind.
        resolve: Resolver override (tests).
        tools: The MCP server whose registry providers call into.
        turns: Running turns by conversation id.
    """

    settings:        Settings
    proxy_port:      Callable[[], Optional[int]] = lambda: None
    adapter_factory: AdapterFactory = adapter_for
    resolve:         Optional[Resolver] = None
    tools:           Optional[Any] = None
    turns:           Dict[int, TurnHandle] = field(default_factory=dict)

    def refused_ports(self) -> FrozenSet[int]:
        """
        Phantom's own API and proxy ports.
        """

        ports = {self.settings.API_PORT, self.settings.PROXY_PORT, self.settings.PROXY_ADVERTISE_PORT, self.proxy_port()}

        return frozenset(port for port in ports if port)

    def own_service_ports(self) -> FrozenSet[int]:
        """
        Those, with the ports of the interface and a local database.
        """

        addresses = [urlsplit(value) for value in (*self.settings.CORS_ORIGINS, self.settings.DATABASE_URL)]
        ports = {part.port or (5432 if 'postgres' in part.scheme else None) for part in addresses}

        return self.refused_ports() | frozenset(port for port in ports if port)

    def wake_all(self) -> None:
        """
        Wake every running turn.
        """

        for handle in list(self.turns.values()):
            handle.wake.set()
