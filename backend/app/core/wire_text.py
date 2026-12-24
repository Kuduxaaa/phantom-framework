"""
Text taken from HTTP messages, in a form that can be stored and sent on.

A header or a request target may hold bytes that are not UTF-8. The HTTP
library marks such bytes with lone surrogates, which neither JSON nor the
database can hold; read as Latin-1, each byte becomes one character and
nothing is lost.
"""

from typing import Iterable, List, Optional, Sequence


def storable(text: Optional[str]) -> Optional[str]:
    """
    The text without lone surrogates; unchanged when it has none.
    """

    if text is None or text.isascii():
        return text

    for handling in ('strict', 'surrogateescape'):
        try:
            data = text.encode('utf-8', handling)

            return text if handling == 'strict' else data.decode('latin-1')

        except UnicodeEncodeError:
            continue

    return text.encode('utf-8', 'replace').decode('utf-8')


def storable_pairs(headers: Optional[Iterable[Sequence[str]]]) -> List[List[str]]:
    """
    Header pairs as lists, each name and value storable.
    """

    return [[storable(str(part)) for part in pair] for pair in headers or []]
