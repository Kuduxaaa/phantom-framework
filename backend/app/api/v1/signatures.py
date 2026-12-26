"""
Signature endpoints.

Validation always runs through the backend engine; the client never
implements its own rules.
"""

from typing import Annotated, List, Optional

from fastapi import APIRouter, File, Query, UploadFile, status

from app.api.deps import Signatures
from app.api.v1.connections.guard import UserOnly
from app.services.signature_import import MAX_UPLOAD, SignatureImportService
from app.services.signature_revisions import SignatureRevisionService
from app.models import SignatureSource
from app.schemas.signature import (
    SignatureBulk,
    SignatureBulkResult,
    SignatureRevisionRead,
    SignatureCreate,
    SignatureDetail,
    SignatureImportResult,
    SignatureKind,
    SignatureMatch,
    SignaturePage,
    SignatureRead,
    SignatureUpdate,
    SignatureValidate,
    ValidationReport,
)


router = APIRouter(prefix='/signatures', tags=['signatures'])


@router.get('', response_model=List[SignatureRead])
async def list_signatures(
    signatures: Signatures,
    search:     Optional[str] = Query(default=None, max_length=255),
    category:   Optional[str] = Query(default=None, max_length=100),
    source:     Optional[SignatureSource] = None,
    active:     Optional[bool] = None,
) -> List[SignatureRead]:
    """
    List signatures.
    """

    return await signatures.list(search, category, source, active)


@router.get('/page', response_model=SignaturePage)
async def page_signatures(
    signatures: Signatures,
    search:     Optional[str] = Query(default=None, max_length=255),
    kind:       SignatureKind = 'all',
    group:      Optional[str] = Query(default=None, max_length=100),
    offset:     int = Query(default=0, ge=0),
    limit:      int = Query(default=100, ge=1, le=500),
) -> SignaturePage:
    """
    A part of the library in the order it is shown, with the counts of
    its groups and filters.
    """

    return await signatures.page(SignatureMatch(search=search, kind=kind, group=group), offset, limit)


@router.post('/validate', response_model=ValidationReport)
async def validate_signature(payload: SignatureValidate, signatures: Signatures) -> ValidationReport:
    """
    Parse and validate a template without saving it.
    """

    return signatures.validate(payload.template)


@router.post('', response_model=SignatureDetail, status_code=status.HTTP_201_CREATED)
async def create_signature(payload: SignatureCreate, signatures: Signatures) -> SignatureDetail:
    """
    Create a user signature.
    """

    return await signatures.create(payload)


@router.post('/bulk', response_model=SignatureBulkResult, dependencies=UserOnly)
async def change_signatures(payload: SignatureBulk, signatures: Signatures) -> SignatureBulkResult:
    """
    Turn many signatures on or off, or delete many custom ones: those in
    `ids`, or all that `match` finds. User only.
    """

    return await signatures.bulk(payload)


@router.post('/import', response_model=SignatureImportResult, dependencies=UserOnly)
async def import_signatures(
    signatures: Signatures,
    file:       Annotated[UploadFile, File(description='A Nuclei template (.yaml) or a .zip of them, at most 50 MiB.')],
    dry_run:    bool = False,
    active:     bool = True,
) -> SignatureImportResult:
    """
    Import Nuclei HTTP templates (multipart field `file`).

    `dry_run=true` reads the file and says what would happen, storing
    nothing. Templates Phantom cannot run exactly as written are left out
    and counted by reason. `active` turns the new ones on, except those
    that change, lock or load a target. User only.
    """

    data = await file.read(MAX_UPLOAD + 1)

    return await SignatureImportService(signatures.session, signatures.bus).run(file.filename or '', data, dry_run, active)


@router.get('/{signature_pk}', response_model=SignatureDetail)
async def get_signature(signature_pk: int, signatures: Signatures) -> SignatureDetail:
    """
    Get a signature with its template.
    """

    return SignatureDetail.model_validate(await signatures.get(signature_pk))


@router.patch('/{signature_pk}', response_model=SignatureDetail)
async def update_signature(signature_pk: int, payload: SignatureUpdate, signatures: Signatures) -> SignatureDetail:
    """
    Edit a user signature or toggle any signature.
    """

    return await signatures.update(signature_pk, payload)


@router.get('/{signature_pk}/revisions', response_model=List[SignatureRevisionRead])
async def signature_revisions(signature_pk: int, signatures: Signatures) -> List[SignatureRevisionRead]:
    """
    Earlier templates of the signature, newest first.
    """

    return await SignatureRevisionService(signatures.session, signatures.bus).revisions(signature_pk)


@router.post('/{signature_pk}/revisions/{revision_id}/restore', response_model=SignatureDetail)
async def restore_signature_revision(signature_pk: int, revision_id: int, signatures: Signatures) -> SignatureDetail:
    """
    Put an earlier template back into a user signature; the template it
    replaces is kept first.
    """

    return await SignatureRevisionService(signatures.session, signatures.bus).restore(signature_pk, revision_id)


@router.delete('/{signature_pk}', status_code=status.HTTP_204_NO_CONTENT)
async def delete_signature(signature_pk: int, signatures: Signatures) -> None:
    """
    Delete a user signature.
    """

    await signatures.delete(signature_pk)
