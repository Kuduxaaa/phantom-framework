"""
Shared plumbing for MCP tools.

Every tool runs inside the backend process against the same runtime
container as the REST API: one database session per call, the same
services, the same event bus. A change made by an agent is therefore
announced to the interface exactly like a change made in the interface.

Every tool declares `requires=(Resource, Action)`. Before it runs, the
call's principal (set from the authenticated token by
`app.mcp.principal`) is checked against the grant
(`app.mcp.enforcement`), and an audit row is written in its own session
after the call, so the tool's own transaction is untouched. Code that
must stay out of an agent's reach whatever its grants, such as changing
redaction policies, still refuses through `in_agent_call`. Captured data
passes through `disclosure()`.
"""

import functools
import inspect

from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Mapping, Optional, Tuple

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError

from app.core.agents.context import current_principal
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import PhantomError
from app.mcp.disclosure import Disclosure
from app.mcp.audit import record_call
from app.mcp.enforcement import Requirement, authorize, requirement
from app.mcp.results import encode, failure, jsonable, validation_details
from app.mcp.services import Services
from app.runtime.container import Container


ToolFunction = Callable[..., Awaitable[Any]]

__all__ = ['Toolkit', 'encode', 'failure', 'jsonable', 'validation_details']


def failure_code(error: Exception) -> str:
    """
    The error code of a call that raised something other than a domain
    error.
    """

    if isinstance(error, (ValidationError, OverflowError)):
        return 'invalid_value'

    return 'conflict' if isinstance(error, IntegrityError) else 'internal_error'


class Toolkit:
    """
    Registers tools on an MCP server and gives them access to the runtime.

    Attributes:
        server: MCP server the tools are registered on.
        container: Runtime container shared with the REST API.
        requirements: Requirement of every tool and resource, by name.
    """

    def __init__(self, server: MCPServer, container: Container):
        self.server = server
        self.container = container
        self.requirements: Dict[str, Requirement] = {}

    @asynccontextmanager
    async def services(self) -> AsyncIterator[Services]:
        """
        Open a unit of work for one tool call.

        Yields:
            Services bound to a fresh database session.
        """

        async with self.container.session_factory() as session:
            yield Services(session, self.container)

    async def disclosure(self, reveal_secrets: Optional[bool] = None) -> Disclosure:
        """
        How this call discloses captured data: the saved MCP policy,
        capped by the token's `sensitive.read` grant.

        Raises:
            PermissionDeniedError: Reveal was requested but is not allowed.
        """

        async with self.services() as services:
            policy = (await services.settings.redaction()).mcp

        principal = current_principal()
        sensitive = principal is None or principal.allows(Resource.SENSITIVE, Action.READ)

        return Disclosure.resolve(policy, reveal_secrets, sensitive)

    def register(self, name: str, requires: Optional[Tuple[Resource, Action]], workstation: bool = False) -> Requirement:
        """
        Record the requirement of a capability.

        Raises:
            TypeError: `requires` is missing.
        """

        found = requirement(requires, workstation)
        self.requirements[name] = found

        return found

    async def guarded(self, operation: str, need: Requirement, arguments: Mapping[str, Any], call: Callable[[], Awaitable[Any]]) -> Any:
        """
        Authorize, run and audit one capability call.

        Raises:
            PhantomError: Refused, or raised by the capability.
        """

        principal = current_principal()

        try:
            authorize(principal, need)

        except PhantomError as error:
            await record_call(self.container, principal, operation, need, 'denied', error.code, arguments)
            raise

        try:
            result = await call()

        except PhantomError as error:
            outcome = 'denied' if error.code == 'permission_denied' else 'error'
            await record_call(self.container, principal, operation, need, outcome, error.code, arguments)
            raise

        except Exception as error:
            await record_call(self.container, principal, operation, need, 'error', failure_code(error), arguments)
            raise

        await record_call(self.container, principal, operation, need, 'ok', None, arguments)

        return result

    def tool(
        self,
        name:        str,
        requires:    Optional[Tuple[Resource, Action]] = None,
        workstation: bool = False,
        read_only:   bool = False,
        destructive: bool = False,
        idempotent:  bool = False,
        open_world:  bool = False,
    ) -> Callable[[ToolFunction], ToolFunction]:
        """
        Register an async function as a tool.

        The function's docstring is the tool description and its annotated
        parameters are the input schema. Its return value is serialised as
        compact JSON; domain and validation errors become error results.

        Args:
            name: Tool name.
            requires: (Resource, Action) the tool needs; mandatory.
            workstation: The tool works the workstation itself; no model
                provider is offered it.
            read_only: The tool does not change any state.
            destructive: The tool deletes or discards data.
            idempotent: Repeating the call has no further effect.
            open_world: The tool sends traffic to external hosts.

        Returns:
            Decorator returning the original function.

        Raises:
            TypeError: `requires` is missing.
        """

        need = self.register(name, requires, workstation)

        annotations = ToolAnnotations(
            read_only_hint   = read_only,
            destructive_hint = destructive if not read_only else None,
            idempotent_hint  = idempotent if not read_only else None,
            open_world_hint  = open_world,
        )

        def decorator(function: ToolFunction) -> ToolFunction:
            """
            Wrap and register the function.
            """

            @functools.wraps(function)
            async def run(*args: Any, **kwargs: Any) -> Any:
                """
                Execute the tool and translate its outcome.
                """

                try:
                    return await self.guarded(name, need, kwargs, lambda: self.encoded(function, args, kwargs))

                except PhantomError as error:
                    return failure(error.code, error.message, error.details)

                except ValidationError as error:
                    return failure('invalid_value', 'The arguments are not valid', validation_details(error))

                except IntegrityError:
                    return failure('conflict', 'The change conflicts with existing data')

                except OverflowError:
                    return failure('invalid_value', 'A number in the arguments is too large')

            self.server.add_tool(
                run,
                name              = name,
                description       = inspect.cleandoc(function.__doc__ or ''),
                annotations       = annotations,
                meta              = {'phantom/requires': need.label},
                structured_output = False,
            )

            return function

        return decorator

    @staticmethod
    async def encoded(function: ToolFunction, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> str:
        """
        Run a tool function and serialise its result.
        """

        return encode(await function(*args, **kwargs))
