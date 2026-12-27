"""
Column types shared by the models.
"""

from typing import Any, Optional

from sqlalchemy import Text
from sqlalchemy.types import TypeDecorator


MARK = '\ue000'


class ExactText(TypeDecorator):
    """
    Text that may hold a null character, which a payload is allowed to be.

    PostgreSQL stores none in text, so there it is written as a mark and a
    letter, and read back as it was; the mark itself is written the same
    way, so no value changes. SQLite stores the text as it is.
    """

    impl = Text
    cache_ok = True

    def process_bind_param(self, value: Optional[str], dialect: Any) -> Optional[str]:
        if value is None or dialect.name != 'postgresql':
            return value

        return value.replace(MARK, f'{MARK}m').replace('\0', f'{MARK}0')

    def process_result_value(self, value: Optional[str], dialect: Any) -> Optional[str]:
        if value is None or dialect.name != 'postgresql':
            return value

        return value.replace(f'{MARK}0', '\0').replace(f'{MARK}m', MARK)
