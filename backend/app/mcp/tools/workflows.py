"""
Workflow tools (`docs/guides/workflows.md`). An agent reads workflows and
drafts them from what the user asks for in words. A draft is always
turned off: only the user turns a workflow on, runs it or deletes it,
and an agent changes nothing but the drafts agents made that are still
off.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.workflows import NODES
from app.core.workflows.graph import EVENTS, MAX_EVERY, MAX_STEPS, MIN_EVERY
from app.mcp.toolkit import Toolkit
from app.mcp.tools.note_params import refuse_masked_text
from app.mcp.tools.params import VaultId
from app.schemas.workflow import Step, Trigger, WorkflowRead, WorkflowWrite


Name = Annotated[str, Field(min_length=1, max_length=120, description='Short name saying what it does, in the user\'s language.')]

Description = Annotated[Optional[str], Field(max_length=2000, description='One sentence on what it does.')]

Steps = Annotated[List[Step], Field(min_length=1, max_length=MAX_STEPS, description='Steps in order, of the kinds workflow_options lists; inputs name an output of an earlier step as "step_id.output".')]

Triggers = Annotated[Optional[List[Trigger]], Field(max_length=5, description='When it starts; omit for only when the user runs it.')]


def shown(workflow: WorkflowRead) -> Dict[str, Any]:
    """
    A workflow as agents see it, with whether they may still change it.
    """

    return {**workflow.model_dump(mode='json', exclude={'template'}), 'draft': workflow.template == 'agent' and not workflow.enabled}


def written(name: str, description: Optional[str], steps: List[Step], triggers: Optional[List[Trigger]]) -> WorkflowWrite:
    """
    The definition an agent sent, always turned off.
    """

    refuse_masked_text(name=name, description=description)

    return WorkflowWrite(name=name, description=description, steps=steps, triggers=triggers or [Trigger(kind='manual')], enabled=False)


def register(toolkit: Toolkit) -> None:
    """
    Register the workflow tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('workflow_list', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def workflow_list(vault_id: VaultId) -> Dict[str, Any]:
        """
        The vault's workflows (small jobs that run by themselves) with their steps, triggers and problems.

        Returns:
            {workflows: [{id, name, description, enabled, version, steps,
            triggers, problems, draft}]}; draft is true for one an agent
            made that is still off, the only kind workflow_update changes.
        """

        async with toolkit.services() as services:
            rows = await services.workflows.list(vault_id)

        return {'workflows': [shown(row) for row in rows]}

    @toolkit.tool('workflow_options', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def workflow_options(vault_id: VaultId) -> Dict[str, Any]:
        """
        What a workflow can be made of: the step kinds with their typed inputs, outputs and parameters, and what can start one. Read this before workflow_create.

        Returns:
            {steps, triggers, rules}.
        """

        async with toolkit.services() as services:
            await services.vaults.get(vault_id)

        return {
            'steps': [spec.describe() for spec in NODES.values() if not spec.kind.startswith('program.')],
            'triggers': [
                {'kind': 'manual', 'when': 'the user runs it'},
                {'kind': 'schedule', 'every_minutes': f'{MIN_EVERY} to {MAX_EVERY}', 'when': 'again after each interval; a time of day cannot be chosen'},
                {'kind': 'event', 'event': list(EVENTS), 'when': 'something happened here'},
            ],
            'rules': [
                'A step takes each input from an output of an earlier step with the same type.',
                'A step with attended true cannot be in a workflow that starts by schedule or event.',
                'Only these steps exist: when the request needs something else, say so instead of leaving it out.',
            ],
        }

    @toolkit.tool('workflow_create', requires=(Resource.WORKSPACE, Action.CREATE))
    async def workflow_create(vault_id: VaultId, name: Name, steps: Steps, description: Description = None, triggers: Triggers = None) -> Dict[str, Any]:
        """
        Draft a workflow from the step kinds of workflow_options. It is saved turned off for the user to look over and turn on; nothing runs. A definition with problems is refused with the list of them.

        Returns:
            The workflow as workflow_list lists it.
        """

        payload = written(name, description, steps, triggers)

        async with toolkit.services() as services:
            return shown(await services.workflows.draft(vault_id, payload))

    @toolkit.tool('workflow_update', requires=(Resource.WORKSPACE, Action.UPDATE))
    async def workflow_update(
        vault_id:    VaultId,
        workflow_id: Annotated[int, Field(ge=1)],
        name:        Name,
        steps:       Steps,
        description: Description = None,
        triggers:    Triggers = None,
    ) -> Dict[str, Any]:
        """
        Replace a workflow draft made by an agent that is still turned off; any other workflow is the user's to change. The earlier steps stay as a version.

        Returns:
            The workflow as workflow_list lists it.
        """

        payload = written(name, description, steps, triggers)

        async with toolkit.services() as services:
            return shown(await services.workflows.redraft(vault_id, workflow_id, payload))
