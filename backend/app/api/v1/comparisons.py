"""
Comparison endpoints (`docs/guides/comparer.md`): the working comparison and
saved comparisons of a workspace.

`/comparisons/working` is declared before `/comparisons/{comparison_id}`
so it is not read as an id.
"""

from typing import List, Optional

from fastapi import APIRouter, Query, Response, status as http

from app.api.deps import Comparisons
from app.core.comparer.limits import MAX_SAVED
from app.schemas.comparison import ComparisonCreate, ComparisonRead, ComparisonUpdate, WorkingUpdate


router = APIRouter(prefix='/comparisons', tags=['comparer'])


@router.get('', response_model=List[ComparisonRead])
async def list_comparisons(
    comparisons: Comparisons,
    limit:       int = Query(default=MAX_SAVED, ge=1, le=MAX_SAVED),
) -> List[ComparisonRead]:
    """
    Saved comparisons, pinned first, then most recently changed, with
    the summaries of their flows (`missing` when a flow is gone).
    """

    return await comparisons.list(limit)


@router.post('', response_model=ComparisonRead, status_code=http.HTTP_201_CREATED)
async def create_comparison(payload: ComparisonCreate, comparisons: Comparisons) -> ComparisonRead:
    """
    Save a named comparison of two flows. Announces `comparison.updated`.
    """

    return await comparisons.create(payload)


@router.get('/working', response_model=Optional[ComparisonRead])
async def get_working(comparisons: Comparisons) -> Optional[ComparisonRead]:
    """
    The working comparison the interface fills, or null before one
    exists.
    """

    return await comparisons.working()


@router.put('/working', response_model=ComparisonRead)
async def put_working(payload: WorkingUpdate, comparisons: Comparisons) -> ComparisonRead:
    """
    Set the working comparison's sides and options, creating it on first
    use. Announces `comparison.updated`.
    """

    return await comparisons.save_working(payload)


@router.get('/{comparison_id}', response_model=ComparisonRead)
async def get_comparison(comparison_id: int, comparisons: Comparisons) -> ComparisonRead:
    """
    One comparison with the summaries of its flows.
    """

    return await comparisons.get(comparison_id)


@router.patch('/{comparison_id}', response_model=ComparisonRead)
async def update_comparison(comparison_id: int, payload: ComparisonUpdate, comparisons: Comparisons) -> ComparisonRead:
    """
    Rename, pin, annotate, re-point or re-configure a comparison.
    """

    return await comparisons.update(comparison_id, payload)


@router.delete('/{comparison_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_comparison(comparison_id: int, comparisons: Comparisons) -> Response:
    """
    Delete a comparison; its flows stay in history. Announces
    `comparison.deleted`.
    """

    await comparisons.delete(comparison_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)
