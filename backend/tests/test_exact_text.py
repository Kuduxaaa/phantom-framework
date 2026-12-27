"""
Text with a null character is kept as it was, also on PostgreSQL, which
stores none.
"""

import pytest

from sqlalchemy.dialects import postgresql, sqlite

from app.models.types import MARK, ExactText


@pytest.mark.parametrize('value', ['', 'plain', '\0', 'a\0b\0', MARK, f'{MARK}0', f'{MARK}m\0{MARK}{MARK}0m', None])
def test_every_value_comes_back_as_it_was(value: str) -> None:
    for dialect in (postgresql.dialect(), sqlite.dialect()):
        kind = ExactText()
        stored = kind.process_bind_param(value, dialect)

        assert kind.process_result_value(stored, dialect) == value
        assert dialect.name == 'sqlite' or '\0' not in (stored or '')
