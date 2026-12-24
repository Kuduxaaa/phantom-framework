"""
Agent interface control tools (`docs/agents/ui-control.md`): open,
highlight, select and navigate in the user's window, without a reload.

Each needs `bridge.execute` and the read grant of what it shows. The
action goes only to a window that shares context in the agent's
conversation; the answer says whether it was `delivered`, whether no
window could take it (`no_window`), or whether the window declined it
(`window_declined`: the user turned Navigate off for the conversation, or
unsaved work could not be saved first). Nothing is sent, saved or
deleted on the agent's behalf.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.context import current_principal
from app.core.agents.permissions import Action, Resource
from app.core.bridge.ui_actions import MAX_HIGHLIGHT, MAX_SELECT, NAVIGATION, OUTCOMES, Highlight, UiRef
from app.mcp.toolkit import Toolkit
from app.services.bridge.ui_control import Planned


ConversationId = Annotated[Optional[int], Field(ge=1, description='Your conversation; your most recent one sharing context in the workspace when omitted.')]

VaultId = Annotated[Optional[int], Field(ge=1, description='Workspace of the conversation.')]

Window = Annotated[Optional[str], Field(pattern=r'^[A-Za-z0-9_-]{1,64}$', description='Browser window id (from workspace_context_get); the most recent one when omitted.')]

DETAIL_KEYS = ('found', 'matched', 'reason')


def answer(planned: Planned, outcome: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    The tool result: the outcome, and only the known detail keys of the
    window's answer.
    """

    if outcome is None:
        return {'status': planned.status, 'reason': planned.reason, 'conversation_id': planned.data.get('conversation_id')}

    detail = {key: value for key, value in (outcome.get('detail') or {}).items() if key in DETAIL_KEYS and isinstance(value, (bool, int, str))}

    if isinstance(detail.get('reason'), str):
        detail['reason'] = detail['reason'][:64]

    reason = detail.pop('reason', None) or (outcome['status'] if outcome['status'] != 'done' else None)

    return {
        'status':          OUTCOMES[outcome['status']],
        'reason':          reason,
        'window':          planned.window,
        'action_id':       outcome.get('action_id'),
        'conversation_id': planned.data.get('conversation_id'),
        **detail,
    }


def register(toolkit: Toolkit) -> None:
    """
    Register the interface control tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    async def deliver(planned: Planned) -> Dict[str, Any]:
        """
        Send a planned action and wait for the window's answer.
        """

        if planned.status is not None:
            return answer(planned)

        outcome = await toolkit.container.bridge.state.ui.send(toolkit.container.bus, planned.vault_id, planned.window, planned.data)

        return answer(planned, outcome)

    @toolkit.tool('ui_open', requires=(Resource.BRIDGE, Action.EXECUTE))
    async def ui_open(ref: UiRef, conversation_id: ConversationId = None, vault_id: VaultId = None, window: Window = None) -> Dict[str, Any]:
        """
        Open a research object in the user's window, natively and without a reload: a request (flow), note, finding, report, report_section, comparison, repeater_tab or asset. You need the read grant for it. Unsaved work in the window is saved first; nothing else changes.

        Returns:
            {status: delivered | no_window | window_declined, reason,
            window, action_id, conversation_id}.
        """

        async with toolkit.services() as services:
            planned = await services.bridge.ui.open(current_principal(), ref, None, conversation_id=conversation_id, vault_id=vault_id, window=window)

        return await deliver(planned)

    @toolkit.tool('ui_highlight', requires=(Resource.BRIDGE, Action.EXECUTE))
    async def ui_highlight(
        ref:             UiRef,
        text:            Annotated[Optional[str], Field(min_length=1, max_length=MAX_HIGHLIGHT, description='Text to highlight, as shown on screen (masked values only match their mask).')] = None,
        occurrence:      Annotated[int, Field(ge=1, le=1000, description='Which occurrence of text (1 is the first).')] = 1,
        line_start:      Annotated[Optional[int], Field(ge=1, description='First line of a range to highlight (1-based), instead of text.')] = None,
        line_end:        Annotated[Optional[int], Field(ge=1, description='Last line of the range (inclusive).')] = None,
        part:            Annotated[Optional[str], Field(pattern='^(request|response)$', description='For a flow: request (default) or response.')] = None,
        conversation_id: ConversationId = None,
        vault_id:        VaultId = None,
        window:          Window = None,
    ) -> Dict[str, Any]:
        """
        Open a note, report_section or request (flow) and highlight a text or a line range in it, scrolled into view. The highlight is temporary (the user clears it with Esc or a click) and never changes the document. Matching runs on what the user sees, so it never reveals a masked value.

        Returns:
            {status, reason, window, action_id, conversation_id, found}.
        """

        highlight = Highlight(text=text, occurrence=occurrence, line_start=line_start, line_end=line_end, part=part)

        async with toolkit.services() as services:
            planned = await services.bridge.ui.open(current_principal(), ref, highlight, conversation_id=conversation_id, vault_id=vault_id, window=window)

        return await deliver(planned)

    @toolkit.tool('ui_select', requires=(Resource.BRIDGE, Action.EXECUTE))
    async def ui_select(
        module:          Annotated[str, Field(pattern='^history$', description='Module whose rows to select: history.')],
        ids:             Annotated[List[Annotated[int, Field(ge=1)]], Field(min_length=1, max_length=MAX_SELECT, description='Row ids (flow ids for history).')],
        conversation_id: ConversationId = None,
        vault_id:        VaultId = None,
        window:          Window = None,
    ) -> Dict[str, Any]:
        """
        Select rows in the user's window (History requests), scrolled into view. Selection only: no bulk action runs.

        Returns:
            {status, reason, window, action_id, conversation_id, matched}.
        """

        async with toolkit.services() as services:
            planned = await services.bridge.ui.select(current_principal(), module, ids, conversation_id=conversation_id, vault_id=vault_id, window=window)

        return await deliver(planned)

    @toolkit.tool('ui_navigate', requires=(Resource.BRIDGE, Action.EXECUTE))
    async def ui_navigate(
        target:          Annotated[str, Field(pattern='^(' + '|'.join(sorted(NAVIGATION)) + ')$', description='Page: ' + ', '.join(sorted(NAVIGATION)) + '.')],
        conversation_id: ConversationId = None,
        vault_id:        VaultId = None,
        window:          Window = None,
    ) -> Dict[str, Any]:
        """
        Bring up a page or module in the user's window. Navigation only: it never performs an action there.

        Returns:
            {status, reason, window, action_id, conversation_id}.
        """

        async with toolkit.services() as services:
            planned = await services.bridge.ui.navigate(current_principal(), target, conversation_id=conversation_id, vault_id=vault_id, window=window)

        return await deliver(planned)
