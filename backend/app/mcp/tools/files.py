"""
Workspace file tools: list and search, metadata, create text files, rename,
move, tag, trash, folders and storage statistics.

Every tool needs a `files` grant; a Markdown file that is a research note
also needs the matching `notes` grant, so a files grant never reaches
notes it was not given. Files an agent writes record `actor: agent` with
its registry id. Names reach agents through the MCP redaction policy.
Uploading binary content, purging, archiving and emptying the trash are
left to the user's interface.
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.files.limits import DEFAULT_PAGE, MAX_PAGE, MAX_SEARCH_CHARS
from app.mcp.toolkit import Toolkit
from app.mcp.tools.file_params import FileFolderId, FileId, FileKind, FileName, FilePath, FileStateArg, FileTagIds, FileTextArg
from app.mcp.tools.note_params import refuse_masked_text
from app.mcp.tools.payload_params import optional
from app.repositories import FileFilter
from app.schemas.files import FileCreate, FileUpdate
from app.schemas.notes.fields import FolderName


def register(toolkit: Toolkit) -> None:
    """
    Register the file tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('file_list', requires=(Resource.FILES, Action.READ), read_only=True)
    async def file_list(
        search:    Annotated[Optional[str], Field(max_length=MAX_SEARCH_CHARS, description='Words that must each appear in the name.')] = None,
        folder_id: Annotated[Optional[FileFolderId], Field(description='Only files of this folder.')] = None,
        recursive: Annotated[bool, Field(description='With folder_id, include its subfolders.')] = False,
        state:     Annotated[FileStateArg, Field(description='active (default), archived, trashed, or all outside the trash.')] = 'active',
        kinds:     Annotated[Optional[List[FileKind]], Field(max_length=7, description='Any of these kinds.')] = None,
        tag_ids:   Annotated[Optional[List[int]], Field(max_length=32, description='Files carrying any of these tags.')] = None,
        sort:      Literal['name', 'updated', 'created', 'size', 'kind'] = 'name',
        order:     Literal['asc', 'desc'] = 'asc',
        offset:    Annotated[int, Field(ge=0)] = 0,
        limit:     Annotated[int, Field(ge=1, le=MAX_PAGE)] = DEFAULT_PAGE,
    ) -> Dict[str, Any]:
        """
        List or search the workspace's files (metadata only; read text with file_read).

        Returns:
            {items: [{id, name, folder_id, note_id, kind, mime, size,
            sha256, version, flags, quarantined, editable, state, actor,
            ...}], total, offset, limit, redacted}.
        """

        disclosure = await toolkit.disclosure()

        criteria = FileFilter(
            state      = state,
            kinds      = list(kinds or []),
            tag_ids    = tag_ids or [],
            sort       = sort,
            descending = order == 'desc',
            offset     = offset,
            limit      = limit,
        )

        async with toolkit.services() as services:
            page = await services.files.files.list(criteria, folder_id, recursive, search)

        return {**disclosure.files(page), **disclosure.marker}

    @toolkit.tool('file_get', requires=(Resource.FILES, Action.READ), read_only=True)
    async def file_get(file_id: FileId) -> Dict[str, Any]:
        """
        One file's metadata: type and kind read from its bytes, size, SHA-256, revision, version, flags, provenance and state.

        Returns:
            The file with `redacted`.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            file = await services.files.files.get(file_id)

        return {**disclosure.files(file), **disclosure.marker}

    @toolkit.tool('file_create', requires=(Resource.FILES, Action.CREATE))
    async def file_create(
        name:      Optional[FileName] = None,
        path:      Optional[FilePath] = None,
        folder_id: Annotated[Optional[FileFolderId], Field(description='Folder for name (or the start of path); omit for the top level.')] = None,
        text:      Optional[FileTextArg] = None,
        tag_ids:   Optional[FileTagIds] = None,
        pinned:    Annotated[bool, Field(description='Bookmark the file.')] = False,
    ) -> Dict[str, Any]:
        """
        Create a text file, by name or by relative path. A ".md" file of at most 1 MiB is a research note (needs notes.create too). Recorded with actor "agent".

        Returns:
            The file as file_get returns it.
        """

        refuse_masked_text(text=text, name=name, path=path)

        disclosure = await toolkit.disclosure()
        payload = FileCreate.model_validate(optional(name=name, path=path, folder_id=folder_id, text=text, tag_ids=tag_ids, pinned=pinned))

        async with toolkit.services() as services:
            file = await services.files.files.create(payload)

        return {**disclosure.files(file), **disclosure.marker}

    @toolkit.tool('file_update', requires=(Resource.FILES, Action.UPDATE))
    async def file_update(
        file_id:   FileId,
        name:      Annotated[Optional[FileName], Field(description='New name; omit to keep.')] = None,
        folder_id: Annotated[Optional[int], Field(description='Move to this folder; 0 moves to the top level; omit to keep.')] = None,
        tag_ids:   Annotated[Optional[FileTagIds], Field(description='Replaces the tags as a whole ([] removes them); omit to keep.')] = None,
        pinned:    Annotated[Optional[bool], Field(description='Bookmark (true) or not (false); omit to keep.')] = None,
    ) -> Dict[str, Any]:
        """
        Rename, move, tag or bookmark a file; omitted arguments keep their value. Change text with file_write.

        Returns:
            The file as file_get returns it.
        """

        refuse_masked_text(name=name)

        disclosure = await toolkit.disclosure()
        values = optional(name=name, tag_ids=tag_ids, pinned=pinned)

        if folder_id is not None:
            values['folder_id'] = folder_id or None

        async with toolkit.services() as services:
            file = await services.files.files.update(file_id, FileUpdate.model_validate(values))

        return {**disclosure.files(file), **disclosure.marker}

    @toolkit.tool('file_delete', requires=(Resource.FILES, Action.DELETE), destructive=True)
    async def file_delete(file_id: FileId) -> Dict[str, Any]:
        """
        Move a file to the trash; the user can restore it. Purging is a user action.

        Returns:
            The file with state "trashed".
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            file = await services.files.lifecycle.trash(file_id)

        return {**disclosure.files(file), **disclosure.marker}

    @toolkit.tool('file_folder_list', requires=(Resource.FILES, Action.READ), read_only=True)
    async def file_folder_list() -> Dict[str, Any]:
        """
        The workspace's folders with parent_id (to build the tree); the same tree as the notes.

        Returns:
            {folders: [{id, parent_id, name, ...}], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            folders = await services.files.storage.folders()

        return {**disclosure.files({'folders': folders}), **disclosure.marker}

    @toolkit.tool('file_folder_create', requires=(Resource.FILES, Action.CREATE))
    async def file_folder_create(
        name:      Annotated[FolderName, Field(description='Folder name, no slashes.')],
        parent_id: Annotated[Optional[FileFolderId], Field(description='Parent folder; omit for the top level.')] = None,
    ) -> Dict[str, Any]:
        """
        Create a folder of the workspace's tree (shared with notes).

        Returns:
            The folder.
        """

        async with toolkit.services() as services:
            folder = await services.files.storage.create_folder(name, parent_id)

        return folder.model_dump(mode='json')

    @toolkit.tool('file_stats', requires=(Resource.FILES, Action.READ), read_only=True)
    async def file_stats() -> Dict[str, Any]:
        """
        File storage of the workspace: counts, sizes, revision storage, largest files and the configured limits.

        Returns:
            The statistics with `redacted`.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            stats = await services.files.storage.stats()

        return {**disclosure.files(stats), **disclosure.marker}
