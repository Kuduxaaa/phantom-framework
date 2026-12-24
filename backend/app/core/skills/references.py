"""
References and links inside skill text.

A skill points at Phantom objects with the note syntax, `[[note:12]]` or
`[[file:4|scope letter]]`, and at other skills by id, `[[skill:finding-
validation]]`. References inside code are text. Nothing is copied: the
engine resolves a reference for each reader, through that reader's own
grants and workspace.

Markdown links may point at `http`, `https` or `mailto` addresses, at an
anchor or at a relative path; the engine never fetches them. Any other
scheme (`javascript:`, `data:`, `file:`, ...) is refused.
"""

import re

from dataclasses import dataclass
from typing import List, Optional, Tuple

from app.core.notes.links import LinkKind, mask_code


OBJECT_KINDS = frozenset({*(kind.value for kind in LinkKind), 'file', 'report'})
"""
Object kinds a skill may reference: the note reference kinds plus workspace
files and reports.
"""

SKILL_KIND = 'skill'

REFERENCE = re.compile(r'\[\[([a-z_]{1,20}):([A-Za-z0-9_-]{1,64})(?:\|([^\]\n]{1,200}))?\]\]')

LINK = re.compile(r'\[[^\]\n]*\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"\n]*")?\s*\)')

AUTOLINK = re.compile(r'<([a-zA-Z][a-zA-Z0-9+.-]{1,31}:[^>\s]*)>')

SCHEME = re.compile(r'^([a-zA-Z][a-zA-Z0-9+.-]{0,31}):')

SAFE_SCHEMES = frozenset({'http', 'https', 'mailto'})


@dataclass(frozen=True)
class SkillReference:
    """
    One reference found in skill text.

    Attributes:
        kind: Object kind, or `skill`.
        id: Numeric object id as text, or a skill id.
        alias: Text after `|`, if any.
    """

    kind:  str
    id:    str
    alias: Optional[str] = None

    @property
    def object_id(self) -> Optional[int]:
        """
        The numeric id of an object reference.
        """

        return int(self.id) if self.kind != SKILL_KIND and self.id.isdigit() else None

    def as_dict(self) -> dict:
        """
        Plain form, as stored on the version.
        """

        return {'kind': self.kind, 'id': self.id}


def find_references(text: str) -> List[SkillReference]:
    """
    Every reference of a text outside code, in order, repeats included.
    """

    found = []

    for match in REFERENCE.finditer(mask_code(text)):
        alias = text[match.start(3):match.end(3)].strip() if match.group(3) else None
        found.append(SkillReference(match.group(1), match.group(2), alias or None))

    return found


def reference_problem(reference: SkillReference) -> Optional[str]:
    """
    Why a reference is malformed, None when it is well formed.
    """

    if reference.kind == SKILL_KIND:
        return None if re.match(r'^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$', reference.id) else f'[[skill:{reference.id}]] is not a skill id'

    if reference.kind not in OBJECT_KINDS:
        return f'[[{reference.kind}:{reference.id}]]: unknown reference kind'

    if not reference.id.isdigit():
        return f'[[{reference.kind}:{reference.id}]]: object ids are numbers'

    return None


def distinct_references(texts: List[str]) -> List[SkillReference]:
    """
    The distinct references of several texts, in first-mention order.
    """

    seen = {}

    for text in texts:
        for reference in find_references(text):
            seen.setdefault((reference.kind, reference.id), reference)

    return list(seen.values())


def unsafe_links(text: str) -> List[Tuple[str, str]]:
    """
    Links whose scheme is not allowed.

    Returns:
        (target, scheme) pairs.
    """

    masked = mask_code(text)
    found = []

    for match in [*LINK.finditer(masked), *AUTOLINK.finditer(masked)]:
        target = text[match.start(1):match.end(1)]
        scheme = SCHEME.match(target)

        if scheme and scheme.group(1).lower() not in SAFE_SCHEMES:
            found.append((target[:120], scheme.group(1).lower()))

    return found
