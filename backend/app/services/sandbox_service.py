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
from typing import Any, Dict, FrozenSet, Optional, Tuple
from urllib.parse import urlsplit, urlunsplit

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.events import EventBus
from app.core.exceptions import EngagementRefusedError, InvalidValueError, ScopeViolationError
from app.core.sandbox_tools import TOOL_NAMES, TOOLS, WORKDIR, command_line
from app.core.scope import DEFAULT_PORTS
from app.core.scope_patterns import join_port
from app.core.scope_resolve import resolved_refusal
from app.core.workspace_files import file_pattern, relative, replaced, workspace_path
from app.repositories.reach import own_policy
from app.runtime.engagement import EngagementRuntime, scope_checked
from app.runtime.sandbox import EXISTING, HOST_NAME, IS_FOLDER, IS_LARGE, IS_MISSING, SHOWN, ExecResult, SandboxRuntime
from app.schemas.sandbox import SandboxResult, SandboxToolResult
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService
from app.utils.logger import logger


HOST = re.compile(r'[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?', re.IGNORECASE)

FILE_SECONDS = 30

LINE = 2_000

MATCH_LINE = 400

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

    async def read_file(self, path: str, offset: int = 1, limit: int = 1_000) -> Dict[str, Any]:
        """
        Lines of a workspace text file.

        Raises:
            InvalidValueError: The path is not a text file in the workspace.
            ServiceUnavailableError: Docker is not available.
        """

        require(Resource.TESTING, Action.READ)

        full = workspace_path(path)
        script = f'{EXISTING} grep -c "" < "$1"; sed -n "$2,$3p;$3q" -- "$1"'
        result = self.usable(path, await self.runtime.run_files(['sh', '-c', script, 'sh', full, str(offset), str(offset + limit - 1)], FILE_SECONDS))
        count, _, text = result.stdout.partition('\n')
        lines = [line if len(line) <= LINE else f'{line[:LINE]}…' for line in text.removesuffix('\n').split('\n')] if text else []
        content = '\n'.join(lines)

        return {
            'path':      relative(full),
            'offset':    offset,
            'lines':     int(count or 0),
            'content':   content[:SHOWN],
            'truncated': int(count or 0) >= offset + limit or len(content) > SHOWN,
        }

    async def write_file(self, path: str, content: str) -> Dict[str, Any]:
        """
        Create or replace a workspace file.
        """

        require(Resource.TESTING, Action.CREATE)

        name = self.file_name(path)
        found: Dict[str, bool] = {}

        def change(existing: ExecResult) -> str:
            if existing.exit_code == IS_FOLDER:
                raise InvalidValueError(f'{path} is a folder', details={'field': 'path'})

            found['replaced'] = existing.exit_code != IS_MISSING

            return content

        await self.runtime.rewrite(name, change)

        return {'path': name, 'size': len(content.encode('utf-8')), **found}

    async def edit_file(self, path: str, old_text: str, new_text: str, replace_all: bool = False) -> Dict[str, Any]:
        """
        Replace a passage of a workspace file.
        """

        require(Resource.TESTING, Action.UPDATE)

        name = self.file_name(path)
        found: Dict[str, int] = {}

        def change(existing: ExecResult) -> str:
            text = self.usable(path, existing).stdout
            changed = replaced(text, old_text, new_text, replace_all)
            found['replacements'] = text.count(old_text)

            return changed

        await self.runtime.rewrite(name, change)

        return {'path': name, **found}

    async def find_files(self, pattern: str, path: str = '.', limit: int = 100) -> Dict[str, Any]:
        """
        Workspace files whose path matches, the newest first.
        """

        require(Resource.TESTING, Action.READ)

        full, matcher = workspace_path(path), file_pattern(pattern)
        result = await self.runtime.run_files(['find', full, '-type', 'f', '-printf', '%T@ %s %P\\n'], FILE_SECONDS)

        if result.exit_code != 0 and not result.stdout:
            raise InvalidValueError(f'{path} is not a folder in the workspace', details={'field': 'path'})

        rows = []

        for line in result.stdout.splitlines():
            changed, size, name = (line.split(' ', 2) + ['', ''])[:3]

            if name and size.isdigit() and matcher.fullmatch(name):
                rows.append((float(changed), relative(f'{full}/{name}'), int(size)))

        rows.sort(reverse=True)

        return {'files': [{'path': name, 'size': size} for _changed, name, size in rows[:limit]], 'total': len(rows), 'truncated': len(rows) > limit}

    async def search_files(self, pattern: str, path: str = '.', include: Optional[str] = None, ignore_case: bool = False, limit: int = 100) -> Dict[str, Any]:
        """
        Lines of the workspace's text files that match an expression.
        """

        require(Resource.TESTING, Action.READ)

        full = workspace_path(path)
        argv = ['grep', '-rHnIE', f'-m{limit + 1}', *(['-i'] if ignore_case else []), *([f'--include={include}'] if include else []), '-e', pattern, '--', full]
        result = await self.runtime.run_files(argv, FILE_SECONDS)

        if result.exit_code not in (0, 1) and not result.stdout:
            raise InvalidValueError(f'The search failed: {(result.stderr.strip() or "it took too long")[:300]}', details={'field': 'pattern'})

        lines = result.stdout.splitlines()

        return {
            'matches':   [line.removeprefix(f'{WORKDIR}/')[:MATCH_LINE] for line in lines[:limit]],
            'truncated': len(lines) > limit or result.timed_out,
        }

    @staticmethod
    def file_name(path: str) -> str:
        name = relative(workspace_path(path))

        if name == '.':
            raise InvalidValueError('Name a file in the workspace', details={'field': 'path'})

        return name

    @staticmethod
    def usable(path: str, result: ExecResult) -> ExecResult:
        """
        What was read, when it is a whole text file.
        """

        problems = {IS_FOLDER: 'is a folder', IS_MISSING: 'is not in the workspace', IS_LARGE: 'is too large to edit; change it with a shell command'}
        problem = problems.get(result.exit_code) or ('could not be read' if result.exit_code else 'is not a UTF-8 text file' if '\0' in result.stdout or '\ufffd' in result.stdout else None)

        if problem:
            raise InvalidValueError(f'{path} {problem}', details={'field': 'path'})

        return result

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
