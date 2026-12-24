"""
Notes as Markdown files.

A note exports as one Markdown document with a small front matter
(title, tags, template, times). Portable exports carry nothing that only
makes sense inside this workstation: references become the text a
reader sees (the alias written in the note, else the object's current
label), and no note, workspace or object id is written. Several notes export
as a ZIP of such files, laid out by folder. Redaction is applied by the
caller to the finished text.
"""

import io
import json
import zipfile

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from app.core.notes.links import LinkKind, LinkMatch, replace_links
from app.core.notes.text import slug


Labels = Dict[Tuple[LinkKind, int], Optional[str]]


@dataclass(frozen=True)
class NoteDocument:
    """
    What one exported note is made of.

    Attributes:
        id: Note id, written only in non-portable exports.
        title: Note title.
        body: Markdown body as stored.
        tags: Tag names.
        template: Template the note was made from, if any.
        created_at: Creation time.
        updated_at: Last change.
        folder: Folder names from the top level down.
    """

    id:         int
    title:      str
    body:       str
    tags:       List[str] = field(default_factory=list)
    template:   Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    folder:     List[str] = field(default_factory=list)


def portable_reference(match: LinkMatch, labels: Labels) -> str:
    """
    The plain text a reference becomes in a portable export.

    Args:
        match: The reference.
        labels: Current labels by (kind, id); None for missing objects.

    Returns:
        The alias, else the object's label, else a missing marker.
    """

    if match.alias:
        return match.alias

    label = labels.get((match.kind, match.object_id))

    return label if label else f'(removed {match.kind.value})'


def front_matter(document: NoteDocument, portable: bool) -> str:
    """
    YAML front matter of a note; strings are JSON-quoted, which YAML reads
    as double-quoted scalars.
    """

    lines = ['---', f'title: {json.dumps(document.title, ensure_ascii=False)}']

    if document.tags:
        lines.append('tags: [' + ', '.join(json.dumps(name, ensure_ascii=False) for name in document.tags) + ']')

    if document.template:
        lines.append(f'template: {document.template}')

    if document.created_at:
        lines.append(f'created: {document.created_at.isoformat()}')

    if document.updated_at:
        lines.append(f'updated: {document.updated_at.isoformat()}')

    if not portable:
        lines.append(f'phantom_note: {document.id}')

    lines.append('---')

    return '\n'.join(lines) + '\n\n'


def render_note(document: NoteDocument, labels: Labels, portable: bool) -> str:
    """
    One note as a Markdown document.

    Args:
        document: The note.
        labels: Current labels of the objects it references.
        portable: Replace references with plain text and leave ids out.

    Returns:
        Markdown text.
    """

    body = replace_links(document.body, lambda match: portable_reference(match, labels)) if portable else document.body

    return front_matter(document, portable) + body.rstrip('\n') + '\n'


def file_path(document: NoteDocument, taken: Set[str]) -> str:
    """
    A unique path for a note inside an export bundle.

    Args:
        document: The note.
        taken: Paths already used (updated).

    Returns:
        For example `recon/api/login-flow.md`.
    """

    folder = '/'.join(slug(name, 'folder') for name in document.folder)
    stem = slug(document.title)
    prefix = f'{folder}/' if folder else ''
    path = f'{prefix}{stem}.md'
    counter = 2

    while path.lower() in taken:
        path = f'{prefix}{stem}-{counter}.md'
        counter += 1

    taken.add(path.lower())

    return path


def bundle(files: List[Tuple[str, str]]) -> bytes:
    """
    A ZIP archive of text files.

    Args:
        files: (path, UTF-8 text) pairs.

    Returns:
        Archive bytes.
    """

    buffer = io.BytesIO()

    with zipfile.ZipFile(buffer, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        for path, text in files:
            archive.writestr(path, text.encode('utf-8'))

    return buffer.getvalue()
