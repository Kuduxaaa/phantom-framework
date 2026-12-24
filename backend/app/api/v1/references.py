"""
Checking `[[kind:id]]` references against a workspace
(`docs/agents/model-providers.md`, Evidence).

The Agent page sends the text of an agent's or a model's answer and gets
each reference it cites with whether that object exists in the workspace and
its current label, so the user sees which evidence is real before
relying on it. Nothing is stored; the user's interface only.
"""

from typing import List

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from app.api.deps import ContainerDep, SessionDep
from app.api.v1.settings import refuse_agent_transport
from app.schemas.notes import NoteLinkRead
from app.services.notes.link_service import NoteLinkService
from app.services.workspace_service import WorkspaceService


def user_only(request: Request) -> None:
    """
    Refuse requests that arrive through an agent transport.
    """

    refuse_agent_transport(request, 'references', 'Reference checks')


router = APIRouter(tags=['notes'], dependencies=[Depends(user_only)])


class ReferenceCheck(BaseModel):
    """
    Up to 100 texts of at most 200,000 characters each.
    """

    texts: List[str] = Field(max_length=100)


class ReferenceResults(BaseModel):
    """
    The references of each text, in the order sent; `exists: false` for
    an object that is not in the workspace.
    """

    results: List[List[NoteLinkRead]]


@router.post('/references/resolve', response_model=ReferenceResults)
async def resolve_references(payload: ReferenceCheck, session: SessionDep, container: ContainerDep) -> ReferenceResults:
    """
    Resolve the `[[kind:id]]` references of each text in this workspace.
    """

    await WorkspaceService(session, container.bus).get()

    texts = [text[:200_000] for text in payload.texts]

    return ReferenceResults(results=await NoteLinkService(session, container.bus).resolve_many(texts))
