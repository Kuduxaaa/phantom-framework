"""
File attachment tools (`docs/design/file-attachments.md`): files
attached to findings and reports as evidence.

Attaching pins the file's current revision and copies nothing; file
contents never travel with an attachment. Each call needs the files
grant and, checked by the service, the object's grant: findings or
reports read to list, update to attach or detach.
"""

from typing import Annotated, Any, Dict, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError
from app.mcp.toolkit import Toolkit
from app.mcp.tools.file_params import FileId
from app.mcp.tools.note_params import refuse_masked_text
from app.mcp.tools.params import VaultId
from app.schemas.files import AttachmentCreate


ObjectKind = Annotated[Literal['finding', 'report'], Field(description='What the file is attached to.')]

ObjectId = Annotated[int, Field(ge=1, description='Finding or report id within the workspace.')]

AttachmentNote = Annotated[str, Field(max_length=200, description='Short text shown with the attachment, e.g. "response with the session token".')]

AttachmentId = Annotated[int, Field(ge=1, description='Attachment id (from file_attachments).')]


def register(toolkit: Toolkit) -> None:
    """
    Register the file attachment tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('file_attachments', requires=(Resource.FILES, Action.READ), read_only=True)
    async def file_attachments(
        vault_id:  VaultId,
        file_id:   Annotated[Optional[int], Field(description='Where this file is attached; instead of kind and object_id.')] = None,
        kind:      Optional[ObjectKind] = None,
        object_id: Optional[ObjectId] = None,
    ) -> Dict[str, Any]:
        """
        Files attached to a finding or report (kind and object_id), or where one file is attached (file_id). Each attachment names the pinned revision, size and SHA-256, whether the file changed since or was deleted.

        Returns:
            {attachments: [...], redacted}.
        """

        if (file_id is None) == (kind is None or object_id is None):
            raise InvalidValueError('Send either file_id, or kind and object_id', details={'field': 'file_id'})

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            if file_id is not None:
                rows = await services.files.attachments.of_file(vault_id, file_id)
            else:
                rows = await services.files.attachments.of_object(vault_id, kind, object_id)

        return {**disclosure.files({'attachments': rows}), **disclosure.marker}

    @toolkit.tool('file_attach', requires=(Resource.FILES, Action.UPDATE), idempotent=True)
    async def file_attach(
        vault_id:  VaultId,
        file_id:   FileId,
        kind:      ObjectKind,
        object_id: ObjectId,
        note:      Optional[AttachmentNote] = None,
    ) -> Dict[str, Any]:
        """
        Attach a file to a finding or report as evidence, pinning its current revision (needs findings.update or reports.update). Attaching a file already attached there pins its current revision again. Recorded with actor "agent".

        Returns:
            The attachment and created (false when re-pinned).
        """

        refuse_masked_text(note=note)

        disclosure = await toolkit.disclosure()
        payload = AttachmentCreate(file_id=file_id, kind=kind, object_id=object_id, note=note)

        async with toolkit.services() as services:
            attachment, created = await services.files.attachments.attach(vault_id, payload)

        return {**disclosure.files({'attachment': attachment, 'created': created}), **disclosure.marker}

    @toolkit.tool('file_detach', requires=(Resource.FILES, Action.UPDATE), destructive=True)
    async def file_detach(vault_id: VaultId, attachment_id: AttachmentId) -> Dict[str, Any]:
        """
        Detach a file from its finding or report (needs findings.update or reports.update). The file itself stays.

        Returns:
            {detached: id}.
        """

        async with toolkit.services() as services:
            await services.files.attachments.detach(vault_id, attachment_id)

        return {'detached': attachment_id}
