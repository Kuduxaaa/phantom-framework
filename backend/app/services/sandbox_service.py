"""
The agent's sandbox: external command-line tools against hosts in scope
(`docs/guides/agent-sandbox.md`).

Everything is decided before Docker is touched. A tool gets exactly one
target, checked like a scan's: the scope (with the scope off, the
workspace's own targets), excluded networks, the emergency stop, the
engagement rules and, for an agent, the user's approval. Its options come
from an allowlist, so none can name another host. The agent's own shell
commands run without a network and need no such check.
"""

import ipaddress
import re
import shlex

from datetime import datetime, timezone
from typing import FrozenSet, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.events import EventBus
from app.core.exceptions import EngagementRefusedError, InvalidValueError, ScopeViolationError, ServiceUnavailableError
from app.core.sandbox_tools import TOOL_NAMES, TOOLS, command_line
from app.core.scope import DEFAULT_PORTS
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolved_refusal
from app.repositories.reach import own_policy
from app.runtime.engagement import EngagementRuntime, scope_checked
from app.runtime.sandbox import HOST_NAME, SHOWN, ExecResult, SandboxRuntime
from app.schemas.sandbox import SandboxResult, SandboxToolResult
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService
from app.utils.logger import logger


HOST = re.compile(r'[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?', re.IGNORECASE)

OWN_NAMES = frozenset({'localhost', HOST_NAME, 'gateway.docker.internal'})


def split_target(value: str) -> Tuple[str, Optional[int], Optional[str]]:
    """
    The host, the port it names and, for a URL, the URL.

    Raises:
        InvalidValueError: Not one host or one http(s) URL.
    """

    text = value.strip()
    problem = InvalidValueError('The target has to be one host, host:port or http(s) URL', details={'field': 'target'})

    if not text or not text.isprintable() or any(mark in text for mark in ' \\"\'<>`'):
        raise problem

    bare = '://' not in text

    try:
        if bare:
            text = f'//[{text}]' if text.count(':') > 1 and not text.startswith('[') else f'//{text}'

        parts = urlsplit(text)
        host, port = (parts.hostname or '').rstrip('.'), parts.port

        if ':' in host:
            host = ipaddress.IPv6Address(host).compressed

    except ValueError:
        raise problem from None

    if (bare and (parts.path or parts.query or parts.fragment)) or (not bare and parts.scheme not in ('http', 'https')) or '@' in parts.netloc:
        raise problem

    if ':' not in host and not HOST.fullmatch(host):
        raise problem

    # A numeric last label is an address or an nmap range, never a name.
    if re.fullmatch(r'0x[0-9a-f]+|[0-9-]+', host.rpartition('.')[2], re.IGNORECASE):
        try:
            ipaddress.IPv4Address(host)

        except ValueError:
            raise problem from None

    return host, port, None if bare else text


def on_this_machine(host: str) -> bool:
    """
    Whether a host is the machine Phantom runs on.
    """

    if host.lower() in OWN_NAMES or host.lower().endswith('.localhost'):
        return True

    try:
        address = ipaddress.ip_address(host)

    except ValueError:
        return False

    return address.is_loopback or address.is_unspecified


class SandboxService(BaseService):
    """
    Runs tools and workspace commands for the agent.
    """

    def __init__(self, session, bus: EventBus, runtime: SandboxRuntime, engagement: EngagementRuntime, own_ports: FrozenSet[int] = frozenset()):
        super().__init__(session, bus)

        self.runtime = runtime
        self.engagement = engagement
        self.own_ports = own_ports

    def limit(self, asked: Optional[float]) -> float:
        settings = self.runtime.settings

        return min(asked or settings.SANDBOX_TIMEOUT, settings.SANDBOX_MAX_TIMEOUT)

    async def run_tool(self, name: str, target: str, args: str = '', timeout: Optional[float] = None) -> SandboxToolResult:
        """
        Run a tool against one target, installing it when it is missing.

        Raises:
            InvalidValueError: Unknown tool or option, or not one target.
            ScopeViolationError: The target is not in scope.
            EngagementHaltedError: The emergency stop is on.
            EngagementRefusedError: The engagement rules refuse it.
            ApprovalRequiredError: The user has to approve it first.
            ServiceUnavailableError: Docker or the tool is not available.
        """

        require(Resource.TESTING, Action.EXECUTE)

        if name not in TOOLS:
            raise InvalidValueError(f'Unknown tool {name!r}. Available: {", ".join(TOOL_NAMES)}', details={'field': 'tool'})

        tool = TOOLS[name]
        host, port, url = split_target(target)
        named = f'[{host}]' if ':' in host else host
        address = join_port(host, port) if port else named

        if tool.web:
            address = url = url or f'http://{address}/'

        local = on_this_machine(host)
        reached = HOST_NAME if local else host

        if not tool.web:
            sent = reached

        elif local:
            parts = urlsplit(url)
            sent = urlunsplit(parts._replace(netloc=f'{HOST_NAME}:{port}' if port else HOST_NAME))

        else:
            sent = url

        argv = command_line(name, args, sent, port)

        workspace = await WorkspaceService(self.session, self.bus).get()
        policy = await own_policy(self.session, workspace)

        async with scope_checked(self.engagement, workspace, 'scan', address):
            if not policy.allows(address):
                raise ScopeViolationError(policy.refused_name(address), workspace.name)

            if not tool.web and port is None and policy.limits_ports:
                raise ScopeViolationError(f'{host} without a port (the scope has rules for ports; give host:port)', workspace.name)

            if not tool.single and host.lower() in policy.url_hosts:
                raise ScopeViolationError(f'{host} for {name} (the scope has rules for paths of this host, which {name} cannot keep to)', workspace.name)

            if await resolved_refusal(policy, host):
                raise ScopeViolationError(f'{host} (it resolves into an excluded network)', workspace.name)

        if local:
            wanted = port or (DEFAULT_PORTS[urlsplit(url).scheme] if tool.web else None)

            if wanted is None:
                raise InvalidValueError('Give the port of a service on this machine, such as 127.0.0.1:8081', details={'field': 'target'})

            if wanted in self.own_ports:
                raise InvalidValueError(f"Port {wanted} is Phantom's own", details={'field': 'target', 'reason': 'own_port'})

        await self.engagement.precheck(workspace, 'scan', address)

        if not tool.single and (workspace.engagement or {}).get('daily_budget') is not None:
            raise EngagementRefusedError(f'The workspace has a daily request budget, and requests {name} sends cannot be counted. Use curl, or the built-in scan')

        rules = await self.engagement.authorize(workspace, 'scan', address, count=1)

        def watch() -> Optional[str]:
            refused = self.engagement.refusal(rules)

            return refused.message if refused is not None and refused.code != 'budget_spent' else None

        result, installed = await self.runtime.run_tool(tool, argv, self.limit(timeout), watch)

        return SandboxToolResult(**self.shown(shlex.join(argv), result), tool=name, target=target.strip(), installed=installed, saved_as=await self.saved(name, result))

    async def run_command(self, command: str, timeout: Optional[float] = None) -> SandboxResult:
        """
        Run a shell command on the workspace files, without a network.

        Raises:
            ServiceUnavailableError: Docker is not available.
        """

        require(Resource.TESTING, Action.EXECUTE)

        return SandboxResult(**self.shown(command, await self.runtime.run_shell(command, self.limit(timeout))))

    async def reset(self) -> None:
        """
        Remove the containers; the workspace files stay.
        """

        require(Resource.TESTING, Action.EXECUTE)

        await self.runtime.reset()

    @staticmethod
    def shown(command: str, result: ExecResult) -> dict:
        return {
            'command':     command,
            'exit_code':   result.exit_code,
            'stdout':      result.stdout[:SHOWN],
            'stderr':      result.stderr[:SHOWN],
            'timed_out':   result.timed_out,
            'duration_ms': result.duration_ms,
            'truncated':   max(len(result.stdout), len(result.stderr)) > SHOWN,
            'stopped':     result.stopped,
        }

    async def saved(self, name: str, result: ExecResult) -> Optional[str]:
        """
        Keep a tool's output in the workspace; the run counts even when
        that fails.
        """

        if not result.stdout:
            return None

        path = f'runs/{datetime.now(timezone.utc):%Y%m%d-%H%M%S-%f}-{name}.txt'

        try:
            await self.runtime.save(path, result.stdout)

        except Exception:
            logger.warning('Could not keep the output of %s in the sandbox workspace', name, exc_info=True)

            return None

        return path
