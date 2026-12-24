"""
Observation tools (`docs/guides/observations.md`): what recorded traffic
already shows, without sending anything.
"""

from typing import Annotated, Any, Dict

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.redaction import redact_data
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import VaultId
from app.schemas.observation import ObservationPick, TokenCheck


def register(toolkit: Toolkit) -> None:
    """
    Register the observation tools.
    """

    @toolkit.tool('observation_list', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def observation_list(vault_id: VaultId) -> Dict[str, Any]:
        """
        What the recorded requests already show: error details, open directories, weak session
        cookies, serialized objects, unsigned tokens and more, grouped by host. Sends nothing.
        A good first look at a target with traffic.

        Returns:
            {read, items: [{kind, host, title, severity, count, examples: [{flow_id, path,
            evidence}], finding_id}], tokens: [flow ids with a JSON Web Token]}.
        """

        async with toolkit.services() as services:
            return redact_data((await services.observations.list(vault_id)).model_dump(mode='json'))

    @toolkit.tool('observation_record', requires=(Resource.FINDINGS, Action.CREATE))
    async def observation_record(
        vault_id: VaultId,
        kind:     Annotated[str, Field(max_length=32, description='kind of an observation_list item.')],
        host:     Annotated[str, Field(max_length=262, description='host of that item.')],
    ) -> Dict[str, Any]:
        """
        Record an observation as a finding, with its requests linked; an open finding that says
        the same is returned instead.

        Returns:
            {finding_id, title}.
        """

        async with toolkit.services() as services:
            return (await services.observations.record(vault_id, ObservationPick(kind=kind, host=host))).model_dump(mode='json')

    @toolkit.tool('jwt_check', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def jwt_check(vault_id: VaultId, flow_id: Annotated[int, Field(ge=1, description='A request that carries a JSON Web Token.')]) -> Dict[str, Any]:
        """
        Read the JSON Web Tokens of a recorded request and try well-known signing secrets on
        them offline. Values and the secret stay masked.

        Returns:
            {tried, tokens: [{algorithm, claims, expires_at, weak_secret, problems}]}.
        """

        async with toolkit.services() as services:
            return (await services.observations.tokens(vault_id, TokenCheck(flow_id=flow_id))).model_dump(mode='json')
