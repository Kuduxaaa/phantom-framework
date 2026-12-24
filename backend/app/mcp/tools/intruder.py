"""
Intruder tools: create, estimate, start, pause, cancel and read attacks.

Agents run attacks within the same scope as the user and stricter
quotas: at most 10,000 requests per attack and 10 requests per second.
The user can limit agents to create and estimate (`intruder.agents =
preview`); agents cannot change that setting. Requests of an attack an
agent created or started never reach the workstation's own settings,
retention or MCP endpoints. Results go through the MCP redaction policy.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.redaction import redact_text
from app.mcp.toolkit import Toolkit
from app.mcp.tools.intruder_views import attack_result, refuse_masked
from app.mcp.tools.params import FlowId, TextArgument, VaultId
from app.schemas.intruder import AttackCreate, MatcherSpec, PayloadSetSpec, RunOptionsSpec


AttackId = Annotated[int, Field(description='Attack id within the workspace (from attack_create).')]


def inline_values(payload_sets: List[PayloadSetSpec]) -> List[str]:
    """
    Every inline value and step argument of the payload sets.
    """

    found: List[str] = []

    for payload_set in payload_sets:
        found.extend(getattr(payload_set.source, 'values', None) or [])

        for step in payload_set.processing:
            found.extend(str(value) for value in step.model_dump().values() if isinstance(value, str))

    return found


def register(toolkit: Toolkit) -> None:
    """
    Register the attack tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('attack_create', requires=(Resource.TESTING, Action.CREATE))
    async def attack_create(
        vault_id:     VaultId,
        flow_id:      Annotated[Optional[FlowId], Field(description='Build the template from this request in history (its stored, unmasked request).')] = None,
        template:     Annotated[TextArgument, Field(description=(
            'Raw HTTP request with positions marked §value§ (the marked text is the base value; §§ is an empty '
            'insertion point; a literal § is \\§). Required without flow_id.'
        ))] = None,
        scheme:       Annotated[Optional[Literal['http', 'https']], Field(description='Endpoint scheme (default: the flow\'s).')] = None,
        host:         Annotated[Optional[str], Field(description='Endpoint host; must be in the workspace scope to start.', max_length=255)] = None,
        port:         Annotated[Optional[int], Field(ge=1, le=65535, description='Endpoint port.')] = None,
        auto_mark:    Annotated[bool, Field(description='Mark id-looking path segments and query, form, JSON and cookie values when the template has no positions.')] = False,
        name:         Annotated[Optional[str], Field(description='Attack name (default "METHOD host/path").', max_length=255)] = None,
        strategy:     Annotated[Literal['sniper', 'battering_ram', 'pitchfork', 'cluster_bomb'], Field(description=(
            'sniper: each position in turn; battering_ram: one payload in every position; pitchfork: payload i of '
            'every position together; cluster_bomb: every combination.'
        ))] = 'sniper',
        payload_sets: Annotated[Optional[List[PayloadSetSpec]], Field(description=(
            'Per position ("position": "1", ...; omit for a shared set): source {kind: collection (collection_id), '
            'list (values), numbers (start, stop, step, format), null (count)} and processing steps.'
        ))] = None,
        matchers:     Annotated[Optional[List[MatcherSpec]], Field(description='Grep rules: status, length, text (literal or regex), time.')] = None,
        options:      Annotated[Optional[RunOptionsSpec], Field(description='concurrency (1-20), rate (agents: at most 10/s), jitter_ms, timeout, retries, follow_redirects, update_content_length.')] = None,
    ) -> Dict[str, Any]:
        """
        Create an attack (a draft) from a request in history or a raw template.

        Nothing is sent until attack_start. Use attack_estimate to see the
        exact request count and what would stop the attack from starting.
        Fails with "invalid_value" for a malformed template or configuration,
        or when masked placeholders would be sent (pass flow_id instead of
        copying a masked request).

        Returns:
            The attack with its configuration and positions (redacted by policy).
        """

        sets = payload_sets or []
        refuse_masked([template or '', *inline_values(sets)])

        payload = AttackCreate(
            name         = name,
            flow_id      = flow_id,
            scheme       = scheme,
            host         = host,
            port         = port,
            template     = template,
            auto_mark    = auto_mark,
            strategy     = strategy,
            payload_sets = sets,
            matchers     = matchers or [],
            options      = options or RunOptionsSpec(),
        )

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            attack = await services.intruder.attacks.create(vault_id, payload)

        return attack_result(attack, disclosure)

    @toolkit.tool('attack_estimate', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def attack_estimate(vault_id: VaultId, attack_id: AttackId) -> Dict[str, Any]:
        """
        Exact number of requests an attack would send, under the agent quota.

        Returns:
            {total, strategy, positions [{name, base, set, count}], sets
            [{key, kind, count, steps, collection_id, collection_name}],
            warnings, problems (what stops it from starting, quota included),
            can_start, seconds (least run time at the rate), quota, redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            estimate = await services.intruder.attacks.estimate(vault_id, attack_id)

        record = estimate.model_dump(mode='json')

        if not disclosure.reveal:
            record['positions'] = [{**item, 'base': redact_text(item['base'])} for item in record['positions']]

        return {**record, **disclosure.marker}

    @toolkit.tool('attack_start', requires=(Resource.TESTING, Action.EXECUTE), open_world=True)
    async def attack_start(vault_id: VaultId, attack_id: AttackId) -> Dict[str, Any]:
        """
        Start a draft attack: requests are sent in the background within the scope and rate limits.

        Fails with "permission_denied" when the user allows agents to preview
        attacks only, "invalid_value" with `problems` when the estimate has
        any (over 10,000 requests or 10 requests per second for agents),
        "invalid_state" when two attacks already run in the vault, and
        "out_of_scope" when the endpoint host is out of scope. Each request
        is checked again before it is sent; refused ones are recorded as
        errors. Follow progress with attack_get and attack_results.

        When the user has agent approvals on, the first call answers
        "approval_required" with `approval_id`; call again once the user has
        approved it (one start per approval).

        Returns:
            The running attack.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            attack = await services.intruder.control.start(vault_id, attack_id)

        return attack_result(attack, disclosure)

    @toolkit.tool('attack_pause', requires=(Resource.TESTING, Action.EXECUTE), idempotent=True)
    async def attack_pause(vault_id: VaultId, attack_id: AttackId) -> Dict[str, Any]:
        """
        Pause a running attack: no new requests; those in flight finish. The user can resume it.

        Returns:
            The paused attack.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            attack = await services.intruder.control.pause(vault_id, attack_id)

        return attack_result(attack, disclosure)

    @toolkit.tool('attack_cancel', requires=(Resource.TESTING, Action.EXECUTE), destructive=True)
    async def attack_cancel(vault_id: VaultId, attack_id: AttackId) -> Dict[str, Any]:
        """
        Cancel a running or paused attack for good; results so far are kept.

        Returns:
            The cancelled attack.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            attack = await services.intruder.control.cancel(vault_id, attack_id)

        return attack_result(attack, disclosure)

    @toolkit.tool('attack_get', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def attack_get(vault_id: VaultId, attack_id: AttackId) -> Dict[str, Any]:
        """
        One attack: status (draft, running, paused, completed, cancelled, failed), counters and configuration.

        Returns:
            {id, name, status, actor, strategy, total, sent, errors, matched,
            next_index, rate (requests/s while running), error, template,
            positions, payload_sets, matchers, options, redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            attack = await services.intruder.attacks.get(vault_id, attack_id)

        return attack_result(attack, disclosure)
