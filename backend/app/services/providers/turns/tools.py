"""
Function calling through the canonical capability registry
(`docs/agents/model-providers.md`, "Function calling").

The functions offered to a model are the MCP tools themselves: their
names, descriptions and input schemas, filtered to what the provider
principal is granted, what may be offered at all (`policy.offered`) and
the conversation's allowlist. `conversation_id` is removed
from every schema and set by Phantom to the conversation itself, so a
model cannot act through another conversation (the interface control
tools).

A call runs the MCP tool in-process under the provider principal, so it
passes through exactly the same wrapper as an MCP client: grant check, the services' own `require()` and hard rules, redaction
(`Disclosure`) and one audit row (transport `provider`).
"""

import copy
import json
import re

from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional

from app.agents.providers.types import ToolSpec
from app.core.agents.context import acting_as
from app.core.agents.principal import Principal
from app.services.providers.policy import needs_approval, offered


DESCRIPTION_LIMIT = 600

SET_BY_PHANTOM = ('conversation_id',)

RESULT_LIMIT = 24_000

SELF_GATED = frozenset({'browser_open', 'browser_act', 'browser_prove'})
"""
Tools that ask the user themselves, for the one step that needs it.
"""

DRAFTS = frozenset({'repeater_tab_create', 'repeater_tab_update', 'attack_create', 'callback_create'})
"""
Tools that only prepare work the user can see and undo. Nothing is sent
until a send or start, which asks.
"""

OFFERED_AS = {
    'sandbox_read':  'read',
    'sandbox_write': 'write',
    'sandbox_edit':  'edit',
    'sandbox_glob':  'glob',
    'sandbox_grep':  'grep',
    'sandbox_run':   'shell',
    'skill_get':     'skill',
    'web_fetch':     'webfetch',
    'web_search':    'websearch',
}
"""
Tools a model is offered under the short name models know such a function
by. Everything Phantom keeps (messages, approvals, audit, allowlists) has the
tool's own name.
"""

RENAMED = re.compile(rf'\b({"|".join(OFFERED_AS)})\b')

BINARY_KEYS = ('body_base64', 'content_base64', 'raw_base64')


@dataclass(frozen=True)
class Capability:
    """
    One tool a model may call.

    Attributes:
        name: Tool name.
        need: Its requirement.
        spec: The function schema offered.
        destructive: Annotated as destructive.
        open_world: Annotated as sending traffic outside.
        has_conversation: Takes a `conversation_id`.
    """

    name:             str
    need:             Any
    spec:             ToolSpec
    destructive:      bool
    open_world:       bool
    has_conversation: bool = False

    @property
    def grant(self) -> str:
        """
        `resource.action` of the requirement.
        """

        return f'{self.need.resource.value}.{self.need.action.value}'

    def asks(self, auto_approve: Iterable[str]) -> bool:
        """
        Whether a call waits for the user's approval.
        """

        if self.name in SELF_GATED or self.name in DRAFTS:
            return False

        return needs_approval(self.need, self.destructive, self.open_world, auto_approve)


@dataclass(frozen=True)
class Outcome:
    """
    The result of one call.

    Attributes:
        ok: The tool succeeded.
        text: Its JSON result (bounded, binary removed).
        code: Error code when not ok.
    """

    ok:   bool
    text: str
    code: Optional[str] = None


def function_schema(schema: Mapping[str, Any]) -> Dict[str, Any]:
    """
    A tool's input schema without the arguments Phantom sets.
    """

    shaped = copy.deepcopy(dict(schema or {'type': 'object', 'properties': {}}))
    shaped.setdefault('type', 'object')
    shaped.setdefault('properties', {})

    for name in SET_BY_PHANTOM:
        shaped['properties'].pop(name, None)

    shaped['required'] = [name for name in shaped.get('required') or [] if name not in SET_BY_PHANTOM]
    shaped.pop('title', None)

    return shaped


def offered_text(text: str) -> str:
    """
    A description naming other tools as the model knows them.
    """

    return RENAMED.sub(lambda found: OFFERED_AS[found[1]], text)


def stripped(value: Any) -> Any:
    """
    A result with binary fields replaced: binary content is never sent.
    """

    if isinstance(value, dict):
        return {key: ('[binary content not sent]' if key in BINARY_KEYS else stripped(item)) for key, item in value.items()}

    if isinstance(value, list):
        return [stripped(item) for item in value]

    return value


def bounded(text: str) -> str:
    """
    A result text without binary fields, cut to the result limit.
    """

    try:
        text = json.dumps(stripped(json.loads(text)), separators=(',', ':'), default=str)

    except ValueError:
        pass

    return text if len(text) <= RESULT_LIMIT else text[:RESULT_LIMIT] + '…[truncated]'


class ProviderTools:
    """
    The tool registry as seen by providers.

    Attributes:
        server: The MCP server holding the registry.
        requirements: Requirement of every tool by name.
        hidden: Tools that cannot work here and are not offered.
    """

    def __init__(self, server: Any, requirements: Mapping[str, Any], hidden: Iterable[str] = ()):
        self.server = server
        self.requirements = requirements
        self.hidden = frozenset(hidden)
        self._catalog: Optional[Dict[str, Capability]] = None

    async def catalog(self) -> Dict[str, Capability]:
        """
        Every tool that may be offered, built once.
        """

        if self._catalog is None:
            found = {}

            for tool in await self.server.list_tools():
                need = self.requirements.get(tool.name)

                if need is None or not offered(need) or tool.name in self.hidden:
                    continue

                notes = tool.annotations
                schema = tool.input_schema or {}

                found[tool.name] = Capability(
                    name             = tool.name,
                    need             = need,
                    spec             = ToolSpec(OFFERED_AS.get(tool.name, tool.name), offered_text(tool.description or tool.name)[:DESCRIPTION_LIMIT], function_schema(schema)),
                    destructive      = bool(notes and notes.destructive_hint),
                    open_world       = bool(notes and notes.open_world_hint),
                    has_conversation = 'conversation_id' in (schema.get('properties') or {}),
                )

            self._catalog = found

        return self._catalog

    async def allowed(self, principal: Principal, allowlist: Optional[Iterable[str]] = None) -> List[Capability]:
        """
        The tools offered to a principal in a conversation.
        """

        names = set(allowlist) if allowlist is not None else None
        found = []

        for capability in (await self.catalog()).values():
            if principal.allows(capability.need.resource, capability.need.action) and (names is None or capability.name in names):
                found.append(capability)

        return sorted(found, key=lambda item: item.name)

    async def call(self, principal: Principal, capability: Capability, arguments: Mapping[str, Any], conversation_id: Optional[int] = None) -> Outcome:
        """
        Run one tool under the principal through the MCP wrapper, with
        the conversation itself.
        """

        values = {key: value for key, value in dict(arguments or {}).items() if key not in SET_BY_PHANTOM}

        if capability.has_conversation and conversation_id is not None:
            values['conversation_id'] = conversation_id

        with acting_as(principal):
            try:
                result = await self.server.call_tool(capability.name, values)

            except Exception as error:
                message = str(error).split('\n', 1)[0][:300] or type(error).__name__

                return Outcome(False, json.dumps({'error': {'code': 'invalid_value', 'message': message}}), 'invalid_value')

        text = ''.join(getattr(item, 'text', '') for item in getattr(result, 'content', None) or [])

        if getattr(result, 'is_error', False):
            try:
                code = json.loads(text)['error']['code']

            except (ValueError, KeyError, TypeError):
                code = 'error'

            return Outcome(False, bounded(text), code)

        return Outcome(True, bounded(text))
