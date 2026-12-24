"""
References from a note to research objects: `[[kind:id]]`.

One syntax, written in the Markdown body:

    [[finding:3]]              a reference
    [[flow:812|login replay]]  a reference with the text to show

`kind` is one of `LinkKind`, `id` the object's numeric id in the workspace,
and the optional text after `|` (up to 200 characters, no `]` or line
break) is what a reader sees instead of the object's own label.
References inside fenced code blocks and inline code spans are text,
not references. Nothing is copied from the object: the note keeps only
the kind and the id, and reads resolve them to the object's current
label, or report it missing.

`[[file:id]]` names a file of the workspace's workspace. A Markdown file that
is a note and the note itself are one document: graph and backlinks read
`[[file:id]]` of such a file as `[[note:id]]` of its note.
"""

import enum
import re

from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple


class LinkKind(str, enum.Enum):
    """
    The research objects a note can reference.
    """

    FLOW       = 'flow'
    TARGET     = 'target'
    FINDING    = 'finding'
    SCAN       = 'scan'
    ASSET      = 'asset'
    NOTE       = 'note'
    PAYLOADS   = 'payloads'
    ATTACK     = 'attack'
    REPEATER   = 'repeater'
    COMPARISON = 'comparison'
    FILE       = 'file'


KINDS = '|'.join(kind.value for kind in LinkKind)

LINK = re.compile(r'\[\[(' + KINDS + r'):(\d{1,12})(?:\|([^\]\n]{1,200}))?\]\]')

FENCE = re.compile(r'^ {0,3}(`{3,}|~{3,})[^\n]*\n.*?(?:^ {0,3}\1[`~]*[ \t]*$|\Z)', re.M | re.S)

INLINE_CODE = re.compile(r'(`+)[^\n]*?\1')


@dataclass(frozen=True)
class LinkMatch:
    """
    One reference found in a body.

    Attributes:
        kind: Object kind.
        object_id: Object id.
        alias: Text written after `|`, if any.
        start: Offset of `[[` in the body.
        end: Offset after `]]`.
    """

    kind:      LinkKind
    object_id: int
    alias:     Optional[str]
    start:     int
    end:       int


def _blank(match: re.Match) -> str:
    """
    The matched text with every character but line breaks made a space,
    so offsets in the masked body stay the offsets of the original.
    """

    return re.sub(r'[^\n]', ' ', match.group(0))


def mask_code(body: str) -> str:
    """
    The body with code blocks and inline code blanked out.

    Args:
        body: Markdown text.

    Returns:
        Text of the same length where code is spaces.
    """

    return INLINE_CODE.sub(_blank, FENCE.sub(_blank, body))


def find_links(body: str) -> List[LinkMatch]:
    """
    Every reference in a body, in order, outside code.

    Args:
        body: Markdown text.

    Returns:
        Matches, repeats included.
    """

    found = []

    for match in LINK.finditer(mask_code(body)):
        alias = body[match.start(3):match.end(3)].strip() if match.group(3) else None

        found.append(LinkMatch(LinkKind(match.group(1)), int(match.group(2)), alias or None, match.start(), match.end()))

    return found


def distinct_links(body: str) -> List[Tuple[LinkKind, int]]:
    """
    The distinct objects a body references, in first-mention order.

    Args:
        body: Markdown text.

    Returns:
        (kind, id) pairs.
    """

    return list(dict.fromkeys((match.kind, match.object_id) for match in find_links(body)))


def replace_links(body: str, render: Callable[[LinkMatch], str]) -> str:
    """
    The body with every reference outside code replaced.

    Args:
        body: Markdown text.
        render: Text for one reference.

    Returns:
        The rewritten body; code is left exactly as written.
    """

    parts = []
    cursor = 0

    for match in find_links(body):
        parts.append(body[cursor:match.start])
        parts.append(render(match))
        cursor = match.end

    parts.append(body[cursor:])

    return ''.join(parts)
