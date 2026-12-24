"""
Agents named with `@` in a message.
"""

import re

from typing import Dict, Iterable, List


def mentioned(text: str, names: Iterable[str]) -> List[str]:
    """
    The agents a text calls, in the order it names them, each once. A
    name may hold spaces; the longest that fits wins. An `@` inside a
    word, such as an e-mail address, calls nobody.
    """

    known: Dict[str, str] = {name.lower(): name for name in names}

    if not known:
        return []

    choices = '|'.join(re.escape(name) for name in sorted(known, key=len, reverse=True))
    found = re.findall(rf'(?<![\w@./+-])@({choices})(?![\w@-]|\.\w)', text, re.IGNORECASE)

    return list(dict.fromkeys(known[name.lower()] for name in found))
