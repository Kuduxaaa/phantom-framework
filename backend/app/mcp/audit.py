"""
The audit row of one MCP call (`docs/agents/permissions.md`, "Audit").

Written in its own session after the call, so the capability's own
transaction is untouched; a failure to audit is logged and never changes
the call's result.
"""

import logging

from typing import Any, Mapping, Optional

from app.core.agents.principal import Principal
from app.mcp.enforcement import Requirement, object_refs
from app.runtime.container import Container
from app.services.agents import AgentServices


logger = logging.getLogger('phantom.mcp')


async def record_call(
    container:  Container,
    principal:  Optional[Principal],
    operation:  str,
    need:       Requirement,
    vault_id:   Optional[int],
    outcome:    str,
    error_code: Optional[str],
    arguments:  Mapping[str, Any],
) -> None:
    """
    Write one audit row: who, the grant checked, the vault, the outcome
    and the ids the call named; never other arguments or content.

    Args:
        container: Runtime container.
        principal: Who called.
        operation: Tool name or resource URI template.
        need: The capability's requirement.
        vault_id: Vault the call touched.
        outcome: `ok`, `denied` or `error`.
        error_code: Error code when not `ok`.
        arguments: Call arguments (only `*_id` / `*_ids` are kept).
    """

    resource, action = need.effective(vault_id)

    try:
        async with container.session_factory() as session:
            await AgentServices(session, container.bus, container.agents).audit.record(
                principal,
                operation,
                outcome,
                resource   = resource.value,
                action     = action.value,
                vault_id   = vault_id,
                error_code = error_code,
                refs       = {**object_refs(arguments), **dict(principal.work if principal is not None else ())},
            )

    except Exception as error:
        logger.warning('Could not audit %s: %s', operation, type(error).__name__)
