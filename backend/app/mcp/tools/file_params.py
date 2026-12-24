"""
Parameter types shared by the file tools.
"""

from typing import Annotated, List, Literal

from pydantic import Field

from app.core.files.limits import MAX_MESSAGE_CHARS, MAX_NAME_INPUT_CHARS, MAX_TAGS_PER_FILE


FileId = Annotated[int, Field(description='File id within the workspace (from file_list).')]

FileFolderId = Annotated[int, Field(description='Folder id within the workspace (from file_folder_list); folders are shared with notes.')]

FileName = Annotated[str, Field(max_length=MAX_NAME_INPUT_CHARS, description=(
    'File name with its extension, e.g. "login-request.txt"; no slashes, at most 255 bytes. A ".md" name makes a research note.'
))]

FilePath = Annotated[str, Field(max_length=MAX_NAME_INPUT_CHARS * 4, description=(
    'Relative path through existing folders, e.g. "Evidence/login/request.txt"; instead of name. '
    'No leading "/", no "..", no backslashes.'
))]

FileTagIds = Annotated[List[int], Field(max_length=MAX_TAGS_PER_FILE, description='Tag ids of the workspace (from tag_list).')]

FileTextArg = Annotated[str, Field(description=(
    'UTF-8 text, kept exactly as given (at most 8 MiB; a note-backed Markdown file at most 1 MiB).'
))]
"""
Annotated as plain `str` on purpose: the SDK JSON-decodes string
arguments of any other annotation.
"""

MessageText = Annotated[str, Field(max_length=MAX_MESSAGE_CHARS, description='Short description of the change, kept on the revision.')]

FileKind = Literal['markdown', 'text', 'image', 'pdf', 'archive', 'executable', 'binary']

FileStateArg = Literal['active', 'archived', 'trashed', 'all']
