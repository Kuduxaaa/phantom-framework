"""
Filters and ordering of file lists.
"""

from dataclasses import dataclass, field
from typing import Any, List, Optional

from sqlalchemy import exists, select

from app.models import ResearchFile, file_tags


STATES = ('active', 'archived', 'trashed', 'all')

SORTS = ('name', 'updated', 'created', 'size', 'kind')


@dataclass
class FileFilter:
    """
    What a file list keeps and how it is ordered.

    Attributes:
        folder_ids: Only files of these folders (None: any folder).
        unfiled: Only files at the top level.
        state: `active` (neither archived nor trashed), `archived`,
            `trashed` or `all` (everything but the trash).
        kinds: Any of these kinds.
        tag_ids: Files carrying any of these tags.
        pinned: Only bookmarked (True) or other (False) files.
        quarantined: Only quarantined (True) or other (False) files.
        actor: Last written by `user` or `agent`.
        terms: Case-folded words that must each appear in the name.
        sort: `name`, `updated`, `created`, `size` or `kind`.
        descending: Reverse the order.
        offset: Rows skipped.
        limit: Most rows returned.
    """

    folder_ids:  Optional[List[int]] = None
    unfiled:     bool = False
    state:       str = 'active'
    kinds:       List[str] = field(default_factory=list)
    tag_ids:     List[int] = field(default_factory=list)
    pinned:      Optional[bool] = None
    quarantined: Optional[bool] = None
    actor:       Optional[str] = None
    terms:       List[str] = field(default_factory=list)
    sort:        str = 'name'
    descending:  bool = False
    offset:      int = 0
    limit:       int = 100


def state_conditions(state: str) -> List[Any]:
    """
    Conditions of a lifecycle state.
    """

    if state == 'trashed':
        return [ResearchFile.trashed_at.is_not(None)]

    if state == 'archived':
        return [ResearchFile.trashed_at.is_(None), ResearchFile.archived_at.is_not(None)]

    if state == 'all':
        return [ResearchFile.trashed_at.is_(None)]

    return [ResearchFile.trashed_at.is_(None), ResearchFile.archived_at.is_(None)]


def filter_conditions(criteria: FileFilter) -> List[Any]:
    """
    SQL conditions of a filter.
    """

    conditions: List[Any] = [*state_conditions(criteria.state)]

    if criteria.folder_ids is not None:
        conditions.append(ResearchFile.folder_id.in_(criteria.folder_ids or [-1]))

    if criteria.unfiled:
        conditions.append(ResearchFile.folder_id.is_(None))

    if criteria.kinds:
        conditions.append(ResearchFile.kind.in_(criteria.kinds))

    if criteria.pinned is not None:
        conditions.append(ResearchFile.pinned.is_(criteria.pinned))

    if criteria.quarantined is not None:
        conditions.append(ResearchFile.quarantined.is_(criteria.quarantined))

    if criteria.actor is not None:
        conditions.append(ResearchFile.actor == criteria.actor)

    if criteria.tag_ids:
        conditions.append(exists(
            select(file_tags.c.file_id).where(file_tags.c.file_id == ResearchFile.id, file_tags.c.tag_id.in_(criteria.tag_ids))
        ))

    for term in criteria.terms:
        conditions.append(ResearchFile.name_key.contains(term, autoescape=True))

    return conditions


def ordering(criteria: FileFilter) -> List[Any]:
    """
    ORDER BY of a filter; ties broken by id.
    """

    column = {
        'name':    ResearchFile.name_key,
        'updated': ResearchFile.updated_at,
        'created': ResearchFile.created_at,
        'size':    ResearchFile.size,
        'kind':    ResearchFile.kind,
    }[criteria.sort]

    if criteria.descending:
        return [column.desc(), ResearchFile.id.desc()]

    return [column.asc(), ResearchFile.id.asc()]
