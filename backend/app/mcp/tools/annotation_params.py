"""
Parameter types and checks shared by the tag, annotation and view tools.
"""

from typing import Annotated, List, Optional

from pydantic import Field

from app.core.annotations.limits import MAX_BATCH_IDS, MAX_TAGS_PER_ANNOTATION
from app.core.exceptions import InvalidValueError
from app.core.redaction.restore import PLACEHOLDER
from app.models import AnnotationKind, TagColor


Kind = Annotated[AnnotationKind, Field(description='Object kind: "flow", "target", "finding" or "asset".')]

TagId = Annotated[int, Field(description='Tag id within the workspace (from tag_list).')]

ViewId = Annotated[int, Field(description='Saved view id within the workspace (from view_list).')]

Color = Annotated[TagColor, Field(description=f'Colour from the fixed palette: {", ".join(color.value for color in TagColor)}.')]

TagIdList = Annotated[List[int], Field(max_length=MAX_TAGS_PER_ANNOTATION, description='Tag ids of the workspace (from tag_list).')]

ObjectIds = Annotated[List[int], Field(
    min_length  = 1,
    max_length  = MAX_BATCH_IDS,
    description = f'Object ids of the workspace, up to {MAX_BATCH_IDS:,}.',
)]

NoteText = Annotated[str, Field(description=(
    'Markdown note, up to 4,000 characters, stored as given; "" removes the note, omit to keep it.'
))]
"""
Annotated as plain `str` on purpose: the SDK JSON-decodes string
arguments of any other annotation.
"""


def refuse_masked_note(note: Optional[str]) -> None:
    """
    Refuse a note that carries a redaction placeholder.

    Notes reach agents redacted. A note copied back from a redacted read
    would replace the user's text with placeholders, so it is refused;
    leave `note` out to change only the bookmark or tags.

    Args:
        note: The note an agent wants to store.

    Raises:
        InvalidValueError: The note contains a placeholder.
    """

    if note and PLACEHOLDER.search(note):
        raise InvalidValueError(
            'The note contains a redaction placeholder ("•••••••• (<kind>, <n> chars)"); write the note without '
            'masked values, or omit note to keep the stored one',
            details = {'field': 'note'},
        )
