"""
Typed scope entries of a workspace (`docs/guides/workspace.md`).
"""

from typing import List

from fastapi import APIRouter, Response

from app.api.deps import Scope
from app.schemas.scope import ScopeEntryInput, ScopeEntryPatch, ScopeEntryRead


router = APIRouter(tags=['scope'])


@router.get('/scope/entries', response_model=List[ScopeEntryRead])
async def list_entries(scope: Scope) -> List[ScopeEntryRead]:
    """
    Every scope entry of the workspace, each with whether it applies today.
    """

    return await scope.list()


@router.post('/scope/entries', response_model=ScopeEntryRead, status_code=201)
async def add_entry(payload: ScopeEntryInput, scope: Scope) -> ScopeEntryRead:
    """
    Add an entry; the scope in effect is recomputed and the policy
    version bumped when it changes. Agents may add exclusions only.
    """

    return await scope.add(payload)


@router.patch('/scope/entries/{entry_id}', response_model=ScopeEntryRead)
async def update_entry(entry_id: int, payload: ScopeEntryPatch, scope: Scope) -> ScopeEntryRead:
    """
    Change an entry (user only).
    """

    return await scope.update(entry_id, payload)


@router.delete('/scope/entries/{entry_id}', status_code=204)
async def remove_entry(entry_id: int, scope: Scope) -> Response:
    """
    Remove an entry. Agents may remove inclusions only.
    """

    await scope.remove(entry_id)

    return Response(status_code=204)
