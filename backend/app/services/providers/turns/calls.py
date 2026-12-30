"""
One function call of a turn: record it in the conversation, ask for the
user's approval when the policy says so (the task waits in
`awaiting_approval`), run it through the registry under the provider
principal, record the result and hand it back to the model marked as
untrusted data. A conversation the user lets run without asking
(`bypass_approvals`), or a tool the user always allows in it, skips the question; grants, scope, engagement rules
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
from app.core.redaction import redact_data, redact_text
from app.runtime.provider_state import TurnHandle
from app.services.providers.turns.bridge_ops import TurnBridge
from app.services.providers.turns.framing import untrusted_result
from app.services.providers.turns.question import QUESTION_FUNCTION, ask_user
from app.services.providers.turns.tools import Capability, Outcome, ProviderTools


SHOWN = 1500
VALUE_LIMITS = (600, 200, 60)

WAIT_SECONDS = 5.0

SENDS = frozenset({'flow_replay', 'browser_open', 'scan_start'})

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
    task_id:      int
    lease_id:     str
    provider:     str
    auto_approve: List[str]
    offered:      Dict[str, Capability]
    denied:       set = field(default_factory=set)
    role:         Optional[Any] = None
    helpers:      Optional[Any] = None

    @property
    def asker(self) -> 'CallContext':
        """
        The turn the user answers in: an agent called from a conversation
        asks there, not in its own.
        """

        return getattr(self.role, 'caller', None) or self


def shown(value: Any, mask: bool = True) -> str:
    """
    Arguments (masked: they come from the model) or a result (already
    disclosed under the MCP policy) as shown in the conversation, bounded.

    Data is masked and shortened value by value, so what is shown is still
    the JSON a card can summarise, not JSON cut in the middle.
    """

    if isinstance(value, str):
        text = redact_text(value) if mask else value
    else:
        data = redact_data(value) if mask else value
        text = compact(data)

        for limit in VALUE_LIMITS:
            if len(text) <= SHOWN:
                break

            text = compact(shortened(data, limit))

    return text if len(text) <= SHOWN else text[:SHOWN] + '…'


def compact(value: Any) -> str:
    return json.dumps(value, separators=(',', ':'), default=str)


def shortened(value: Any, limit: int) -> Any:
    """
    The same data with every string cut to `limit` characters.
    """

    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + '…'

    if isinstance(value, dict):
        return {name: shortened(item, limit) for name, item in value.items()}

    if isinstance(value, (list, tuple)):
        return [shortened(item, limit) for item in value]

    return value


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


def refusal_message(text: str) -> Optional[str]:
    """
    What a refused call says needs approval.
    """

    try:
        return str(json.loads(text)['error']['message'])[:500]

    except (ValueError, KeyError, TypeError):
        return None


async def run_call(context: CallContext, call: ToolCall) -> Tuple[str, bool]:
    """
    Gate, run and record one call.

    Returns:
        The tool message content for the model, and whether the call
        failed with a genuine error (a denial or a plan is not a failure).
    """

    if call.name == PLAN_FUNCTION:
        return await publish_plan(context, call), False

    if context.role is not None and context.role.takes(call.name):
        return await role_call(context, call)

    if call.name == QUESTION_FUNCTION and context.role is None:
        return await ask_user(context, call)

    if context.helpers is not None and context.helpers.takes(call.name):
        return await context.helpers.call(call.arguments or {})

    capability: Optional[Capability] = context.offered.get(call.name) or next((item for item in context.offered.values() if item.spec.name == call.name), None)

    if capability is not None:
        call = replace(call, name=capability.name)

    arguments = dict(call.arguments or {})

    await context.bridge.post(context.conversation, MessageType.TOOL_CALL, f'{call.name} {shown(arguments)}', context.task_id, refs_of(arguments))

    if capability is None:
        hint = did_you_mean(call.name, [item.spec.name for item in context.offered.values()])
        message = f'{call.name} is not an available function.' + (f' Did you mean: {hint}?' if hint else ' Call only functions offered to you.')
        outcome = Outcome(False, json.dumps({'error': {'code': 'not_offered', 'message': message}}), 'not_offered')

        return await record(context, call.name, outcome), True

    principal, asker = context.principal, context.asker

    signature = f'{call.name}:{json.dumps(arguments, sort_keys=True, default=str)}'

    if await context.bridge.bypasses(asker.conversation) or await context.bridge.always_allows(asker.conversation, call.name[:120]):
        principal = replace(principal, cleared=True)

    elif capability.asks(context.auto_approve):
        if signature in context.denied:
            outcome = Outcome(False, json.dumps({'error': {'code': 'denied', 'message': 'You already proposed this exact call and the user denied it. Do not propose it again; continue without it or give your answer.'}}), 'denied')

            return await record(context, call.name, outcome), True

        refused = await context.bridge.out_of_scope(str(arguments['url'])) if capability.name in SENDS and arguments.get('url') else None

        if refused is not None:
            return await record(context, call.name, Outcome(False, json.dumps({'error': {'code': 'out_of_scope', 'message': refused}}), 'out_of_scope')), True

        approval_id = await asker.bridge.ask(
            asker.principal,
            asker.task_id,
            asker.lease_id,
            operation = call.name[:120],
            grant     = capability.grant,
            reason    = f'{context.provider} asks to run {call.name} with {shown(arguments)}',
            refs      = refs_of(arguments),
        )

        decision = await wait_for_decision(asker, approval_id)

        await context.bridge.progress(context.principal, context.task_id, context.lease_id, f'{call.name}: {decision}')

        if decision == 'denied':
            context.denied.add(signature)
            outcome = Outcome(False, json.dumps({'error': {'code': 'denied', 'message': 'The user denied this call'}}), 'denied')

            return await record(context, call.name, outcome), False

        principal = replace(principal, cleared=True)

    outcome = await context.tools.call(replace(principal, prompted=True), capability, arguments, context.conversation)

    if outcome.code == 'approval_required' and not principal.cleared:
        if signature in context.denied:
            return await record(context, call.name, Outcome(False, json.dumps({'error': {'code': 'denied', 'message': 'The user already denied this exact step. Do not propose it again.'}}), 'denied')), True

        approval_id = await asker.bridge.ask(
            asker.principal,
            asker.task_id,
            asker.lease_id,
            operation = call.name[:120],
            grant     = capability.grant,
            reason    = refusal_message(outcome.text) or f'{context.provider} asks to run {call.name} with {shown(arguments)}',
            refs      = refs_of(arguments),
        )

        if await wait_for_decision(asker, approval_id) == 'denied':
            context.denied.add(signature)

            return await record(context, call.name, Outcome(False, json.dumps({'error': {'code': 'denied', 'message': 'The user denied this step'}}), 'denied')), False

        outcome = await context.tools.call(replace(principal, cleared=True), capability, arguments, context.conversation)

    return await record(context, call.name, outcome), not outcome.ok


async def role_call(context: CallContext, call: ToolCall) -> Tuple[str, bool]:
    """
    A function that belongs to the work itself (a scan's research), so
    nobody is asked; it is shown and audited like any other call.
    """

    await context.bridge.post(context.conversation, MessageType.TOOL_CALL, f'{call.name} {shown(call.arguments or {})}', context.task_id)

    try:
        outcome = Outcome(True, json.dumps(await context.role.call(call.name, call.arguments, context.principal), default=str))

    except ValueError as error:
        outcome = Outcome(False, json.dumps({'error': {'code': 'invalid_value', 'message': str(error)}}), 'invalid_value')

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
