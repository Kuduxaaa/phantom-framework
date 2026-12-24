"""
Parameter types and helpers shared by the payload tools.
"""

from typing import Annotated, List, Optional

from pydantic import Field

from app.core.exceptions import InvalidValueError
from app.mcp.restore import PLACEHOLDER


ScopeVaultId = Annotated[Optional[int], Field(description=(
    'Workspace whose payload library to use: its own collections plus the global ones. Omit (null) for the '
    'global library only.'
))]

CollectionId = Annotated[int, Field(description='Payload collection id (from payload_collection_list).')]

PayloadText = Annotated[str, Field(description='Text, kept exactly as given (whitespace included).')]


def refuse_masked(values: List[str]) -> None:
    """
    Refuse values that still carry a redaction placeholder.

    A value copied from a redacted result would store the placeholder
    instead of the payload, which is never what the agent meant.

    Args:
        values: Values about to be stored.

    Raises:
        InvalidValueError: A value contains a placeholder.
    """

    masked = [index for index, value in enumerate(values) if PLACEHOLDER.search(value)]

    if masked:
        raise InvalidValueError(
            'Some values contain a redaction placeholder ("•••••••• (<kind>, <n> chars)"); masked values cannot be '
            'stored as payloads',
            details = {'indexes': masked[:20]},
        )


def optional(**values: Optional[object]) -> dict:
    """
    The given keyword values without the omitted (None) ones.
    """

    return {key: value for key, value in values.items() if value is not None}
