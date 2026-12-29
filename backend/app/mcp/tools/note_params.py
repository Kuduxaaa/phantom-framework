"""
Parameter types and checks shared by the note tools.
"""

from typing import Annotated, List, Optional

from pydantic import Field

from app.core.exceptions import InvalidValueError
from app.core.notes.limits import MAX_TAGS_PER_NOTE
from app.core.redaction.restore import PLACEHOLDER


NoteId = Annotated[int, Field(description='Note id within the workspace (from note_list).')]

FolderId = Annotated[int, Field(description='Note folder id within the workspace (from note_folder_list).')]

NoteTagIds = Annotated[List[int], Field(max_length=MAX_TAGS_PER_NOTE, description='Tag ids of the workspace (from tag_list).')]

MarkdownText = Annotated[str, Field(description=(
    'Markdown, kept exactly as given, up to 1 MiB. Reference research objects with [[kind:id]] or '
    '[[kind:id|text]]: kinds flow, target, finding, scan, asset, note, payloads, attack, repeater, comparison, file.'
))]
"""
Annotated as plain `str` on purpose: the SDK JSON-decodes string
arguments of any other annotation.
"""

AppendText = Annotated[str, Field(description=(
    'Markdown added as a new paragraph at the end of the stored body, so a journal grows without rewriting '
    'text read redacted; not together with body.'
))]

TitleText = Annotated[str, Field(description='One-line title, up to 200 characters.')]


def refuse_masked_text(**fields: Optional[str]) -> None:
    """
    Refuse note text that carries a redaction placeholder.

    Notes reach agents redacted. Text copied back from a redacted read
    would replace the user's credentials with placeholders, so it is
    refused; to add to a note without rewriting it, use `append`.

    Args:
        **fields: Field name to the text an agent wants to store.

    Raises:
        InvalidValueError: A field contains a placeholder.
    """

    for name, value in fields.items():
        if value and PLACEHOLDER.search(value):
            raise InvalidValueError(
                f'The {name} contains a redaction placeholder ("•••••••• (<kind>, <n> chars)"); write it without masked '
                'values, or use append to add to the note without rewriting the stored text',
                details = {'field': name},
            )
