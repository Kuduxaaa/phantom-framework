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


router = APIRouter(prefix='/vaults/{vault_id}/access-checks', tags=['access-checks'])


@router.post('/preview', response_model=AccessPreview)
async def preview(vault_id: int, payload: AccessSelection, access: Access) -> AccessPreview:
    """
    What a selection comes to before anything is sent: requests kept and
    left out, hosts, how many change data, and the owners recognised.
    """

    return await access.preview(vault_id, payload)


@router.get('', response_model=List[AccessCheckSummary])
async def list_checks(vault_id: int, access: Access) -> List[AccessCheckSummary]:
    """
    The vault's checks, newest first.
    """

    return await access.list(vault_id)


@router.post('', response_model=AccessCheckRead, status_code=201)
async def create_check(vault_id: int, payload: AccessCheckCreate, access: Access) -> AccessCheckRead:
    """
    Plan a check and start it. Safe methods only unless `unsafe` is set.
    """

    return await access.create(vault_id, payload)


@router.get('/{check_id}', response_model=AccessCheckRead)
async def get_check(vault_id: int, check_id: int, access: Access) -> AccessCheckRead:
    """
    A check with its rows, the ones that matter first.
    """

    return await access.get(vault_id, check_id)


@router.patch('/{check_id}', response_model=AccessCheckRead)
async def update_check(vault_id: int, check_id: int, payload: AccessCheckUpdate, access: Access) -> AccessCheckRead:
    """
    Rename, or read the results again with other trusted accounts.
    """

    return await access.update(vault_id, check_id, payload)


@router.post('/{check_id}/cancel', response_model=AccessCheckSummary)
async def cancel_check(vault_id: int, check_id: int, access: Access) -> AccessCheckSummary:
    """
    Stop a running check; its rows so far are kept.
    """

    return await access.cancel(vault_id, check_id)


@router.post('/{check_id}/rerun', response_model=AccessCheckRead, status_code=201)
async def rerun_check(vault_id: int, check_id: int, access: Access) -> AccessCheckRead:
    """
    Run the same requests again to see what a fix changed.
    """

    return await access.rerun(vault_id, check_id)


@router.delete('/{check_id}', status_code=204)
async def delete_check(vault_id: int, check_id: int, access: Access) -> Response:
    """
    Delete a check and its rows.
    """

    await access.remove(vault_id, check_id)

    return Response(status_code=204)


@router.post('/{check_id}/rows/{row_id}/finding', response_model=AccessFindingRead, status_code=201)
async def record_finding(vault_id: int, check_id: int, row_id: int, payload: AccessFindingCreate, access: Access) -> AccessFindingRead:
    """
    Record a finding from a row, with both requests as evidence.
    """

    return await access.record_finding(vault_id, check_id, row_id, payload)


@router.post('/{check_id}/rows/{row_id}/expected', response_model=AccessRowRead)
async def mark_expected(vault_id: int, check_id: int, row_id: int, access: Access) -> AccessRowRead:
    """
    Mark this address as fine for everybody; reruns stay quiet about it.
    """

    return await access.mark(vault_id, row_id, True)


@router.delete('/{check_id}/rows/{row_id}/expected', response_model=AccessRowRead)
async def clear_expected(vault_id: int, check_id: int, row_id: int, access: Access) -> AccessRowRead:
    """
    Take the mark off this address.
    """

    return await access.mark(vault_id, row_id, False)


expectations = APIRouter(prefix='/vaults/{vault_id}/access-expectations', tags=['access-checks'])


@expectations.get('', response_model=List[AccessExpectationRead])
async def list_expectations(vault_id: int, access: Access) -> List[AccessExpectationRead]:
    """
    Every address marked as fine for everybody.
    """

    return await access.expectations_of(vault_id)


@expectations.delete('/{expectation_id}', status_code=204)
async def delete_expectation(vault_id: int, expectation_id: int, access: Access) -> Response:
    """
    Take an expectation off.
    """

    await access.forget_expectation(vault_id, expectation_id)

    return Response(status_code=204)


routers = (router, expectations)
