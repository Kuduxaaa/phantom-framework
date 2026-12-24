"""
Asset inventory endpoints (`docs/guides/assets.md`): list, counts, manual
entry, read, observations, change, bulk review and delete.

Static paths (`/assets/counts`, `/assets/review`) are declared before
`/assets/{asset_id}`, so they are not read as ids.
"""

from typing import Optional

from fastapi import APIRouter, Query, Request, Response, status as http

from app.api.deps import Assets
from app.api.v1.settings import refuse_agent_transport
from app.api.v1.assets.params import Filter
from app.core.assets.limits import DEFAULT_PAGE, MAX_PAGE
from app.schemas.assets import AssetCounts, AssetCreate, AssetDetail, AssetPage, AssetUpdate, BulkResult, BulkReview, ObservationPage
from app.schemas.assets.fields import Sort, Source


router = APIRouter(prefix='/assets', tags=['assets'])


@router.get('', response_model=AssetPage)
async def list_assets(
    assets:   Assets,
    criteria: Filter,
    sort:     Sort = 'last_seen',
    cursor:   Optional[str] = Query(default=None, max_length=512),
    limit:    int = Query(default=DEFAULT_PAGE, ge=1, le=MAX_PAGE),
) -> AssetPage:
    """
    One page of the inventory: filters `type`, `review`, `scope`, `tag`,
    `source` (repeatable), `search`, `seen_since`, `has_findings`,
    `active`, `bookmarked`, `host`; continue with `cursor=next_cursor`.
    """

    return await assets.inventory.list(criteria, sort, cursor, limit)


@router.get('/counts', response_model=AssetCounts)
async def asset_counts(assets: Assets) -> AssetCounts:
    """
    Counts by type, review and scope, and how far the sync has read.
    """

    return await assets.inventory.counts()


@router.post('', response_model=AssetDetail, status_code=http.HTTP_201_CREATED)
async def create_asset(payload: AssetCreate, assets: Assets) -> AssetDetail:
    """
    Add an asset by hand (review `accepted` unless given). An existing
    asset gains a manual observation. Announces `asset.updated`.
    """

    return await assets.inventory.create(payload)


@router.post('/review', response_model=BulkResult)
async def review_assets(payload: BulkReview, assets: Assets) -> BulkResult:
    """
    One review decision for up to 1,000 assets. Announces `asset.updated`.
    """

    return await assets.inventory.review(payload)


@router.get('/{asset_id}', response_model=AssetDetail)
async def get_asset(asset_id: int, assets: Assets) -> AssetDetail:
    """
    One asset with its latest observations, relations, history and
    reference counts.
    """

    return await assets.inventory.get(asset_id)


@router.get('/{asset_id}/observations', response_model=ObservationPage)
async def asset_observations(
    asset_id: int,
    assets:   Assets,
    source:   Optional[Source] = None,
    cursor:   Optional[str] = Query(default=None, max_length=512),
    limit:    int = Query(default=50, ge=1, le=MAX_PAGE),
) -> ObservationPage:
    """
    An asset's observations, newest first, optionally of one source kind.
    """

    return await assets.inventory.observations_of(asset_id, cursor, limit, source)


@router.patch('/{asset_id}', response_model=AssetDetail)
async def update_asset(asset_id: int, payload: AssetUpdate, assets: Assets, request: Request) -> AssetDetail:
    """
    Review, replace custom fields, set the note, or record whether the
    asset's ownership was verified (user only: agent transports are
    refused). Announces `asset.updated`.
    """

    if payload.ownership is not None:
        refuse_agent_transport(request, 'assets', 'Asset ownership')

    return await assets.inventory.update(asset_id, payload)


@router.delete('/{asset_id}', status_code=http.HTTP_204_NO_CONTENT)
async def delete_asset(asset_id: int, assets: Assets) -> Response:
    """
    Delete an asset with its evidence, edges, history and annotation.
    Announces `asset.deleted`.
    """

    await assets.inventory.delete(asset_id)

    return Response(status_code=http.HTTP_204_NO_CONTENT)
