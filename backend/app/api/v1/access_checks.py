"""
Access checks (`docs/guides/access-check.md`): send chosen requests as
every saved account and signed out, and see who got the owner's data.
"""

from typing import List

from fastapi import APIRouter, Response

from app.api.deps import Access
from app.schemas.access_checks import (
    AccessCheckCreate, AccessCheckRead, AccessCheckSummary, AccessCheckUpdate, AccessExpectationRead, AccessFindingCreate,
    AccessFindingRead, AccessPreview, AccessRowRead, AccessSelection,
)


router = APIRouter(prefix='/access-checks', tags=['access-checks'])


@router.post('/preview', response_model=AccessPreview)
async def preview(payload: AccessSelection, access: Access) -> AccessPreview:
    """
    What a selection comes to before anything is sent: requests kept and
    left out, hosts, how many change data, and the owners recognised.
    """

    return await access.preview(payload)


@router.get('', response_model=List[AccessCheckSummary])
async def list_checks(access: Access) -> List[AccessCheckSummary]:
    """
    The workspace's checks, newest first.
    """

    return await access.list()


@router.post('', response_model=AccessCheckRead, status_code=201)
async def create_check(payload: AccessCheckCreate, access: Access) -> AccessCheckRead:
    """
    Plan a check and start it. Safe methods only unless `unsafe` is set.
    """

    return await access.create(payload)


@router.get('/{check_id}', response_model=AccessCheckRead)
async def get_check(check_id: int, access: Access) -> AccessCheckRead:
    """
    A check with its rows, the ones that matter first.
    """

    return await access.get(check_id)


@router.patch('/{check_id}', response_model=AccessCheckRead)
async def update_check(check_id: int, payload: AccessCheckUpdate, access: Access) -> AccessCheckRead:
    """
    Rename, or read the results again with other trusted accounts.
    """

    return await access.update(check_id, payload)


@router.post('/{check_id}/cancel', response_model=AccessCheckSummary)
async def cancel_check(check_id: int, access: Access) -> AccessCheckSummary:
    """
    Stop a running check; its rows so far are kept.
    """

    return await access.cancel(check_id)


@router.post('/{check_id}/rerun', response_model=AccessCheckRead, status_code=201)
async def rerun_check(check_id: int, access: Access) -> AccessCheckRead:
    """
    Run the same requests again to see what a fix changed.
    """

    return await access.rerun(check_id)


@router.delete('/{check_id}', status_code=204)
async def delete_check(check_id: int, access: Access) -> Response:
    """
    Delete a check and its rows.
    """

    await access.remove(check_id)

    return Response(status_code=204)


@router.post('/{check_id}/rows/{row_id}/finding', response_model=AccessFindingRead, status_code=201)
async def record_finding(check_id: int, row_id: int, payload: AccessFindingCreate, access: Access) -> AccessFindingRead:
    """
    Record a finding from a row, with both requests as evidence.
    """

    return await access.record_finding(check_id, row_id, payload)


@router.post('/{check_id}/rows/{row_id}/expected', response_model=AccessRowRead)
async def mark_expected(check_id: int, row_id: int, access: Access) -> AccessRowRead:
    """
    Mark this address as fine for everybody; reruns stay quiet about it.
    """

    return await access.mark(row_id, True)


@router.delete('/{check_id}/rows/{row_id}/expected', response_model=AccessRowRead)
async def clear_expected(check_id: int, row_id: int, access: Access) -> AccessRowRead:
    """
    Take the mark off this address.
    """

    return await access.mark(row_id, False)


expectations = APIRouter(prefix='/access-expectations', tags=['access-checks'])


@expectations.get('', response_model=List[AccessExpectationRead])
async def list_expectations(access: Access) -> List[AccessExpectationRead]:
    """
    Every address marked as fine for everybody.
    """

    return await access.expectations_of()


@expectations.delete('/{expectation_id}', status_code=204)
async def delete_expectation(expectation_id: int, access: Access) -> Response:
    """
    Take an expectation off.
    """

    await access.forget_expectation(expectation_id)

    return Response(status_code=204)


routers = (router, expectations)
