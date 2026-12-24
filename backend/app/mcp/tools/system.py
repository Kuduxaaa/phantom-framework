"""
System tools.
"""

from typing import Any, Dict

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit


def register(toolkit: Toolkit) -> None:
    """
    Register the system tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    container = toolkit.container

    @toolkit.tool('system_info', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def system_info() -> Dict[str, Any]:
        """
        Product version, available scan engines and the live proxy status.

        Call this first to orient yourself: it confirms the backend is up and
        tells you whether the proxy is running and which workspace it captures into.

        Returns:
            {name, version, engines: [name], proxy: ProxyStatus}.
        """

        return {
            'name':    container.settings.PROJECT_NAME,
            'version': container.settings.VERSION,
            'engines': [engine.name for engine in container.registry.available()],
            'proxy':   container.proxy.status(),
        }
