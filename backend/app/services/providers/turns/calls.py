"""
One function call of a turn: record it in the conversation, ask for the
user's approval when the policy says so (the task waits in
`awaiting_approval`), run it through the registry under the provider
principal, record the result and hand it back to the model marked as
untrusted data. A conversation the user lets run without asking
(`bypass_approvals`) skips the question; grants, scope, engagement rules
and budgets hold either way. A denied call answers the model with `denied`; an
expired approval, or a task cancelled meanwhile, ends the turn.
"""

import asyncio
import difflib
import json

from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.agents.providers.types import ToolCall
from app.core.agents.principal import Principal
from app.core.bridge.plan import PLAN_FUNCTION, parse_plan
from app.core.bridge.protocol import MessageType
from app.core.bridge.refs import KIND_RESOURCES
from app.core.bridge.tasks import FINAL
from app.core.redaction import redact_text
from app.runtime.provider_state import TurnHandle
from app.services.providers.turns.bridge_ops import TurnBridge
from app.services.providers.turns.framing import untrusted_result
from app.services.providers.turns.tools import Capability, Outcome, ProviderTools


SHOWN = 1500

WAIT_SECONDS = 5.0

ID_KINDS = {f'{kind}_id': kind for kind in KIND_RESOURCES}


class TurnStopped(Exception):
    """
    The turn cannot go on (task cancelled or failed, approval expired).
    """

    def __init__(self, code: str, message: str):
        super().__init__(message)

        self.code = code
        self.message = message


@dataclass
class CallContext:
    """
    What a call needs from its turn.
    """

    bridge:       TurnBridge
    tools:        ProviderTools
    principal:    Principal
    handle:       TurnHandle
    conversation: int
    vault_id:     int
    task_id:      int
    lease_id:     str
    provider:     str
    auto_approve: List[str]
    offered:      Dict[str, Capability]
    denied:       set = field(default_factory=set)


def shown(value: Any, mask: bool = True) -> str:
    """
    Arguments (masked: they come from the model) or a result (already
    disclosed under the MCP policy) as shown in the conversation, bounded.
    """

    text = value if isinstance(value, str) else json.dumps(value, separators=(',', ':'), default=str)
    text = redact_text(text) if mask else text

    return text if len(text) <= SHOWN else text[:SHOWN] + '…'


def refs_of(arguments: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    References named by a call's `<kind>_id` arguments.
    """

    found = []

    for key, value in arguments.items():
        kind = ID_KINDS.get(key)

        if kind and isinstance(value, int) and not isinstance(value, bool) and value > 0:
            found.append({'kind': kind, 'id': value})

    return found[:20]


async def wait_for_decision(context: CallContext, approval_id: int) -> str:
    """
    Wait until the user decides; the task must stay open meanwhile.

    Returns:
        `approved` or `denied`.

    Raises:
        TurnStopped: Expired, or the task ended.
    """

    while True:
        approval = await context.bridge.approval(approval_id)

        if approval is not None and approval.state in ('approved', 'denied'):
            return approval.state

        if approval is None or approval.state == 'expired':
            raise TurnStopped('approval_expired', 'Nobody decided on the call in time')

        task = await context.bridge.task(context.task_id)

        if task is None or task.state in {state.value for state in FINAL}:
            raise TurnStopped('task_ended', 'The turn was stopped')

        context.handle.wake.clear()

        try:
            await asyncio.wait_for(context.handle.wake.wait(), WAIT_SECONDS)

        except TimeoutError:
            continue


def did_you_mean(name: str, offered: Iterable[str]) -> str:
    """
    The offered function names closest to one the model asked for, so a
    misremembered or invented name points back to a real tool instead of
    a dead end. Spaces are treated as underscores first.
    """

    candidates = difflib.get_close_matches(name.replace(' ', '_').lower(), list(offered), n=3, cutoff=0.4)

    return ', '.join(candidates)


async def run_call(context: CallContext, call: ToolCall) -> Tuple[str, bool]:
    """
    Gate, run and record one call.

    Returns:
        The tool message content for the model, and whether the call
        failed with a genuine error (a denial or a plan is not a failure).
    """

    if call.name == PLAN_FUNCTION:
        return await publish_plan(context, call), False

    capability: Optional[Capability] = context.offered.get(call.name)
    arguments = {key: value for key, value in (call.arguments or {}).items() if key != 'vault_id'}

    await context.bridge.post(context.conversation, MessageType.TOOL_CALL, f'{call.name} {shown(arguments)}', context.task_id, refs_of(arguments))

    if capability is None:
        hint = did_you_mean(call.name, context.offered)
        message = f'{call.name} is not an available function.' + (f' Did you mean: {hint}?' if hint else ' Call only functions offered to you.')
        outcome = Outcome(False, json.dumps({'error': {'code': 'not_offered', 'message': message}}), 'not_offered')

        return await record(context, call.name, outcome), True

    principal = context.principal

    signature = f'{call.name}:{json.dumps(arguments, sort_keys=True, default=str)}'

    if await context.bridge.bypasses(context.conversation):
        principal = replace(principal, cleared=True)

    elif capability.asks(context.auto_approve):
        if signature in context.denied:
            outcome = Outcome(False, json.dumps({'error': {'code': 'denied', 'message': 'You already proposed this exact call and the user denied it. Do not propose it again; continue without it or give your answer.'}}), 'denied')

            return await record(context, call.name, outcome), True

        approval_id = await context.bridge.ask(
            context.principal,
            context.task_id,
            context.lease_id,
            operation = call.name[:120],
            grant     = capability.grant,
            reason    = f'{context.provider} asks to run {call.name} with {shown(arguments)}',
            refs      = refs_of(arguments),
        )

        decision = await wait_for_decision(context, approval_id)

        await context.bridge.progress(context.principal, context.task_id, context.lease_id, f'{call.name}: {decision}')

        if decision == 'denied':
            context.denied.add(signature)
            outcome = Outcome(False, json.dumps({'error': {'code': 'denied', 'message': 'The user denied this call'}}), 'denied')

            return await record(context, call.name, outcome), False

        principal = replace(principal, cleared=True)

    outcome = await context.tools.call(principal, capability, arguments, context.vault_id, context.conversation)

    return await record(context, call.name, outcome), not outcome.ok


async def publish_plan(context: CallContext, call: ToolCall) -> str:
    """
    The model's plan, shown on its task: kept in the task's progress, no
    approval (it changes nothing in the workspace) and no tool rows.
    """

    try:
        steps = parse_plan((call.arguments or {}).get('steps'))

    except ValueError as error:
        return json.dumps({'error': {'code': 'invalid_value', 'message': f'plan refused: {error}'}})

    running = next((step.title for step in steps if step.state == 'running'), None)

    await context.bridge.progress(context.principal, context.task_id, context.lease_id, running or 'Planning', plan=steps)

    return json.dumps({'ok': True, 'steps': len(steps)})


async def record(context: CallContext, name: str, outcome: Outcome) -> str:
    """
    Post the result and return it marked as untrusted.
    """

    state = 'ok' if outcome.ok else (outcome.code or 'error')

    await context.bridge.post(context.conversation, MessageType.TOOL_RESULT, f'{name} → {state}\n{shown(outcome.text, mask=False)}', context.task_id)

    return untrusted_result(name, outcome.text)


def offered_map(capabilities: Iterable[Capability]) -> Dict[str, Capability]:
    """
    Offered tools by name.
    """

    return {capability.name: capability for capability in capabilities}
