"""
Filters, ranking and cursor of note lists.

Search is portable SQL, the same on SQLite and PostgreSQL: every term
must appear in the title or the body (case-insensitive `LIKE` on
`lower()`, wildcards escaped), and notes whose title holds more of the
terms rank first. Pages are ordered by (rank, updated_at, id), newest
first, and continue from a cursor made of the last row's three values,
so paging stays exact while notes change.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, List, Optional, Sequence

from sqlalchemy import and_, case, func, literal, or_, select

from app.models import Note, note_tags


ESCAPE = '\\'


@dataclass(frozen=True)
class NoteCursor:
    """
    Where a page continues: the last row's rank, change time and id.
    """

    rank:       int
    updated_at: datetime
    id:         int


@dataclass
class NoteFilter:
    """
    Criteria of a note list; every given criterion must hold.

    Attributes:
        folder_ids: Notes in any of these folders.
        unfiled: Only notes outside every folder.
        tag_ids: Notes carrying any of these tags.
        pinned: Only pinned (True) or unpinned (False) notes.
        template: Only notes made from this template.
        open_tasks: Only notes with unticked task items.
        actor: Only notes last written by this actor (`user` or `agent`).
        terms: Search terms, lower-case.
        archived: Archived notes instead of active ones.
        cursor: Continue after this row.
        limit: Page size.
    """

    folder_ids: Optional[List[int]] = None
    unfiled:    bool = False
    tag_ids:    List[int] = field(default_factory=list)
    pinned:     Optional[bool] = None
    template:   Optional[str] = None
    open_tasks: bool = False
    actor:      Optional[str] = None
    terms:      List[str] = field(default_factory=list)
    archived:   bool = False
    cursor:     Optional[NoteCursor] = None
    limit:      int = 50


def like_pattern(term: str) -> str:
    """
    A `LIKE` pattern matching a term anywhere, wildcards escaped.
    """

    escaped = term.replace(ESCAPE, ESCAPE * 2).replace('%', f'{ESCAPE}%').replace('_', f'{ESCAPE}_')

    return f'%{escaped}%'


def rank_of(terms: Sequence[str]) -> Any:
    """
    How many of the terms the title holds, as a SQL expression.
    """

    if not terms:
        return literal(0)

    title = func.lower(Note.title)

    return sum((case((title.like(like_pattern(term), escape=ESCAPE), 1), else_=0) for term in terms), literal(0))


def filter_conditions(criteria: NoteFilter) -> List[Any]:
    """
    The WHERE clauses of a filter, without the cursor.
    """

    found: List[Any] = [
        Note.archived_at.is_not(None) if criteria.archived else Note.archived_at.is_(None),
    ]

    if criteria.unfiled:
        found.append(Note.folder_id.is_(None))

    elif criteria.folder_ids is not None:
        found.append(Note.folder_id.in_(criteria.folder_ids or [-1]))

    if criteria.tag_ids:
        found.append(Note.id.in_(select(note_tags.c.note_id).where(note_tags.c.tag_id.in_(criteria.tag_ids))))

    if criteria.pinned is not None:
        found.append(Note.pinned.is_(criteria.pinned))

    if criteria.template is not None:
        found.append(Note.template == criteria.template)

    if criteria.open_tasks:
        found.append(Note.tasks_done < Note.tasks_total)

    if criteria.actor is not None:
        found.append(Note.actor == criteria.actor)

    for term in criteria.terms:
        pattern = like_pattern(term)

        found.append(or_(
            func.lower(Note.title).like(pattern, escape=ESCAPE),
            func.lower(Note.body).like(pattern, escape=ESCAPE),
        ))

    return found


def after_cursor(rank: Any, cursor: NoteCursor) -> Any:
    """
    The rows after a cursor in (rank, updated_at, id) descending order.
    """

    return or_(
        rank < cursor.rank,
        and_(rank == cursor.rank, or_(
            Note.updated_at < cursor.updated_at,
            and_(Note.updated_at == cursor.updated_at, Note.id < cursor.id),
        )),
    )
