"""
Registration plumbing for read-only MCP resources.

A resource is read like a tool is called: for the authenticated
principal, checked against its declared requirement and audited, through
the same services and the MCP redaction policy. Domain errors become a
`ResourceError` whose message is the REST error body, so a client sees the
same codes it sees from tools.
"""

import functools

from typing import Any, Awaitable, Callable, Optional, Tuple

from mcp.server.mcpserver.exceptions import ResourceError

from app.api.errors import error_body
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError, PhantomError
from app.mcp.toolkit import Toolkit, encode


ResourceFunction = Callable[..., Awaitable[Any]]

JSON = 'application/json'


def identifier(value: str, name: str) -> int:
    """
    Parse a numeric identifier taken from a resource URI.

    Args:
        value: URI segment.
        name: Parameter name, for the error.

    Returns:
        The identifier.

    Raises:
        InvalidValueError: The segment is not a positive integer.
    """

    if not value.isdigit():
        raise InvalidValueError(f'{name} must be a positive integer', details={'field': name})

    return int(value)


def resource(
    toolkit:     Toolkit,
    uri:         str,
    name:        str,
    description: str,
    requires:    Optional[Tuple[Resource, Action]] = None,
) -> Callable[[ResourceFunction], ResourceFunction]:
    """
    Register an async function as a JSON resource or resource template.

    Args:
        toolkit: Tool registry bound to the runtime.
        uri: Resource URI or RFC 6570 template, e.g. `phantom://scan/{scan_id}`.
        name: Short resource name.
        description: What the resource holds and when it changes.
        requires: (Resource, Action) a reader needs; mandatory.

    Returns:
        Decorator returning the original function.

    Raises:
        TypeError: `requires` is missing.
    """

    need = toolkit.register(uri, requires)

    def decorator(function: ResourceFunction) -> ResourceFunction:
        """
        Wrap and register the function.
        """

        @functools.wraps(function)
        async def read(*args: Any, **kwargs: Any) -> str:
            """
            Read the resource as compact JSON.
            """

            async def produce() -> str:
                """
                Run the resource function and serialise its result.
                """

                return encode(await function(*args, **kwargs))

            try:
                return await toolkit.guarded(uri, need, kwargs, produce)

            except PhantomError as error:
                raise ResourceError(encode(error_body(error.code, error.message, error.details))) from None

        toolkit.server.resource(uri, name=name, description=description, mime_type=JSON, meta={'phantom/requires': need.label})(read)

        return function

    return decorator
