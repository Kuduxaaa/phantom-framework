"""
Workflow definitions of a vault (`docs/guides/workflows.md`).

Changing, turning on, deleting and starting workflows is the user's: an
agent is refused. An agent may only draft one, always turned off, and
redo a draft an agent made while it is still off. Every change to the steps or triggers keeps the
previous definition as a numbered version, and a run always executes
the version it was started with. A definition with problems is saved so
it can be finished later, but it cannot run.
"""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select

from app.core.agents.context import in_agent_call
from app.core.exceptions import InvalidValueError, NotFoundError, PermissionDeniedError
from app.core.workflows import problems
from app.models.research_workflow import ResearchWorkflow, WorkflowRun, WorkflowVersion
from app.schemas.workflow import WorkflowPatch, WorkflowRead, WorkflowRunRead, WorkflowVersionRead, WorkflowWrite
from app.services.base import BaseService
from app.services.vault_service import VaultService
from app.services.workflows.templates import template


EVENT = 'workflow.updated'

MAX_PER_VAULT = 100

BY_AGENT = 'agent'


def now() -> datetime:
    return datetime.now(timezone.utc)


def user_only(action: str) -> None:
    """
    Refuse an agent call.

    Raises:
        PermissionDeniedError: The call comes from an agent.
    """

    if in_agent_call():
        raise PermissionDeniedError(f'{action} is a decision for the user', details={'action': action})


def checked(payload: WorkflowWrite) -> None:
    """
    Refuse a definition that could not run.

    Raises:
        InvalidValueError: It has problems, listed in the details.
    """

    found = problems(plain(payload.steps), plain(payload.triggers))

    if found:
        raise InvalidValueError(
            'The workflow has problems: ' + '; '.join(f'{item["step"] or "workflow"} {item["field"]}: {item["message"]}' for item in found[:10]),
            details = {'problems': found},
        )


def plain(items: List[Any]) -> List[Dict[str, Any]]:
    return [item.model_dump(exclude_none=True) for item in items]


def read(row: ResearchWorkflow) -> WorkflowRead:
    return WorkflowRead.model_validate({
        **{column: getattr(row, column) for column in ('id', 'vault_id', 'name', 'description', 'enabled', 'version', 'steps', 'triggers', 'template', 'created_at', 'updated_at')},
        'problems': problems(row.steps, row.triggers),
    })


class WorkflowService(BaseService):
    """
    Create, change, list and delete workflows and read their versions
    and runs.
    """

    async def owned(self, vault_id: int, workflow_id: int) -> ResearchWorkflow:
        row = await self.session.get(ResearchWorkflow, workflow_id)

        if row is None or row.vault_id != vault_id:
            raise NotFoundError('Workflow', workflow_id)

        return row

    async def list(self, vault_id: int) -> List[WorkflowRead]:
        rows = (await self.session.execute(select(ResearchWorkflow).where(ResearchWorkflow.vault_id == vault_id).order_by(ResearchWorkflow.name))).scalars()

        return [read(row) for row in rows]

    async def get(self, vault_id: int, workflow_id: int) -> WorkflowRead:
        return read(await self.owned(vault_id, workflow_id))

    async def create(self, vault_id: int, payload: WorkflowWrite, from_template: Optional[str] = None) -> WorkflowRead:
        """
        Raises:
            PermissionDeniedError: An agent asked.
            InvalidValueError: The vault holds the most workflows it may.
        """

        user_only('Creating a workflow')

        return await self.add(vault_id, payload, from_template)

    async def draft(self, vault_id: int, payload: WorkflowWrite) -> WorkflowRead:
        """
        Save an agent's draft, turned off.

        Raises:
            InvalidValueError: It could not run, or the vault is full.
        """

        checked(payload)

        return await self.add(vault_id, payload.model_copy(update={'enabled': False}), BY_AGENT)

    async def redraft(self, vault_id: int, workflow_id: int, payload: WorkflowWrite) -> WorkflowRead:
        """
        Replace a draft an agent made that is still turned off.

        Raises:
            PermissionDeniedError: The workflow is the user's, or is on.
            InvalidValueError: It could not run.
        """

        row = await self.owned(vault_id, workflow_id)

        if row.template != BY_AGENT or row.enabled:
            raise PermissionDeniedError('Changing this workflow is a decision for the user', details={'action': 'workflow_update'})

        checked(payload)

        return await self.change(row, WorkflowPatch(name=payload.name, description=payload.description, steps=payload.steps, triggers=payload.triggers))

    async def add(self, vault_id: int, payload: WorkflowWrite, from_template: Optional[str] = None) -> WorkflowRead:
        """
        Store a new workflow with its first version.
        """

        await VaultService(self.session, self.bus).get(vault_id)

        count = (await self.session.execute(select(func.count()).select_from(ResearchWorkflow).where(ResearchWorkflow.vault_id == vault_id))).scalar_one()

        if count >= MAX_PER_VAULT:
            raise InvalidValueError(f'A workspace holds at most {MAX_PER_VAULT} workflows')

        moment = now()
        row = ResearchWorkflow(
            vault_id = vault_id, name = payload.name.strip(), description = payload.description, enabled = payload.enabled, version = 1,
            steps = plain(payload.steps), triggers = plain(payload.triggers), template = from_template, created_at = moment, updated_at = moment,
        )
        self.session.add(row)
        await self.session.flush()
        self.session.add(WorkflowVersion(workflow_id=row.id, version=1, steps=row.steps, triggers=row.triggers, created_at=moment))
        await self.commit()
        await self.announce(EVENT, {'id': row.id, 'action': 'created'}, vault_id=vault_id)

        return read(row)

    async def from_template(self, vault_id: int, key: str) -> WorkflowRead:
        found = template(key)

        if not found:
            raise NotFoundError('Workflow template', key)

        payload = WorkflowWrite.model_validate({'name': found['name'], 'description': found['description'], 'steps': found['steps'], 'triggers': found['triggers'], 'enabled': False})

        return await self.create(vault_id, payload, key)

    async def update(self, vault_id: int, workflow_id: int, payload: WorkflowPatch) -> WorkflowRead:
        """
        Change a workflow; new steps or triggers make a new version. A
        draft of an agent becomes the user's with their first change.
        """

        user_only('Changing a workflow')

        row = await self.owned(vault_id, workflow_id)

        if row.template == BY_AGENT:
            row.template = None

        return await self.change(row, payload)

    async def change(self, row: ResearchWorkflow, payload: WorkflowPatch) -> WorkflowRead:
        """
        Apply a change to a workflow.
        """

        if payload.name is not None:
            row.name = payload.name.strip()

        if payload.description is not None:
            row.description = payload.description

        if payload.enabled is not None:
            row.enabled = payload.enabled

        steps = plain(payload.steps) if payload.steps is not None else row.steps
        triggers = plain(payload.triggers) if payload.triggers is not None else row.triggers

        if steps != row.steps or triggers != row.triggers:
            row.version += 1
            row.steps, row.triggers = steps, triggers
            self.session.add(WorkflowVersion(workflow_id=row.id, version=row.version, steps=steps, triggers=triggers, created_at=now()))

        row.updated_at = now()
        await self.commit()
        await self.announce(EVENT, {'id': row.id, 'action': 'updated'}, vault_id=row.vault_id)

        return read(row)

    async def delete(self, vault_id: int, workflow_id: int) -> None:
        user_only('Deleting a workflow')
        row = await self.owned(vault_id, workflow_id)
        await self.session.delete(row)
        await self.commit()
        await self.announce(EVENT, {'id': workflow_id, 'action': 'deleted'}, vault_id=vault_id)

    async def versions(self, vault_id: int, workflow_id: int) -> List[WorkflowVersionRead]:
        await self.owned(vault_id, workflow_id)
        rows = (await self.session.execute(select(WorkflowVersion).where(WorkflowVersion.workflow_id == workflow_id).order_by(WorkflowVersion.version.desc()))).scalars()

        return [WorkflowVersionRead.model_validate(row) for row in rows]

    async def restore(self, vault_id: int, workflow_id: int, version: int) -> WorkflowRead:
        """
        Make an earlier version current again, as a new version.
        """

        await self.owned(vault_id, workflow_id)
        earlier = (await self.session.execute(select(WorkflowVersion).where(WorkflowVersion.workflow_id == workflow_id, WorkflowVersion.version == version))).scalar_one_or_none()

        if earlier is None:
            raise NotFoundError('Workflow version', version)

        return await self.update(vault_id, workflow_id, WorkflowPatch.model_validate({'steps': earlier.steps, 'triggers': earlier.triggers}))

    async def runs(self, vault_id: int, workflow_id: int, limit: int = 50) -> List[WorkflowRunRead]:
        await self.owned(vault_id, workflow_id)
        rows = (await self.session.execute(select(WorkflowRun).where(WorkflowRun.workflow_id == workflow_id).order_by(WorkflowRun.id.desc()).limit(limit))).scalars()

        return [WorkflowRunRead.model_validate(row) for row in rows]

    async def run(self, vault_id: int, run_id: int) -> WorkflowRun:
        row = await self.session.get(WorkflowRun, run_id)

        if row is None or row.vault_id != vault_id:
            raise NotFoundError('Workflow run', run_id)

        return row
