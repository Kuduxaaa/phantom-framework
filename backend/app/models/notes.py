"""
The research notebook (`docs/guides/notes.md`): notes, folders, revisions,
references and tags, all owned by a vault (ON DELETE CASCADE).

Notes live in `research_notes`. The initial schema's `notes` table (an
early draft never exposed by any interface) is left in the database
untouched and is no longer mapped.

References (`note_links`) hold only a kind and an object id, never a
foreign key or a copy of the object, so deleting a flow, finding or
target never touches a note: reads report the reference as missing.
Tags are the vault's research tags (`tags`), linked directly through
`note_tags`; deleting a tag or a note removes the link in the same
statement.
"""

from typing import List

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Table, Text, false

from sqlalchemy.orm import relationship

from app.database import Base
from app.models.base import BaseModel


note_tags = Table(
    'note_tags',
    Base.metadata,
    Column('note_id', Integer, ForeignKey('research_notes.id', ondelete='CASCADE'), primary_key=True),
    Column('tag_id', Integer, ForeignKey('tags.id', ondelete='CASCADE'), primary_key=True, index=True),
)
"""
Tags of a note. Both sides cascade.
"""


class NoteFolder(BaseModel):
    """
    A folder of notes. `parent_id` None is the top level; names are unique
    among siblings (case-insensitive, checked by the service). Deleting a
    folder through the service moves its notes and subfolders to its
    parent; the SET NULL rules only guard against a lost parent.
    """

    __tablename__ = 'note_folders'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    parent_id = Column(Integer, ForeignKey('note_folders.id', ondelete='SET NULL'), nullable=True)

    name = Column(String(100), nullable=False)

    __table_args__ = (
        Index('ix_note_folder_vault', 'vault_id', 'parent_id'),
    )


class Note(BaseModel):
    """
    One Markdown note of a vault.

    `size`, `tasks_total` and `tasks_done` are read from the body on every
    save. `template` names the built-in template the note was made from.
    `actor` is the last writer (`user` or `agent`). An archived note
    (`archived_at`) is left out of default lists but keeps its references
    and revisions.
    """

    __tablename__ = 'research_notes'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    folder_id = Column(Integer, ForeignKey('note_folders.id', ondelete='SET NULL'), nullable=True)

    title = Column(String(200), nullable=False)
    body = Column(Text, nullable=False, default='')
    size = Column(Integer, nullable=False, default=0, server_default='0')
    tasks_total = Column(Integer, nullable=False, default=0, server_default='0')
    tasks_done = Column(Integer, nullable=False, default=0, server_default='0')

    pinned = Column(Boolean, nullable=False, default=False, server_default=false())
    template = Column(String(16), nullable=True)
    actor = Column(String(8), nullable=False, default='user', server_default='user')
    archived_at = Column(DateTime(timezone=True), nullable=True)

    tags = relationship('Tag', secondary=note_tags, lazy='selectin', order_by='Tag.id', passive_deletes=True)

    __table_args__ = (
        Index('ix_research_note_order', 'vault_id', 'updated_at', 'id'),
        Index('ix_research_note_folder', 'folder_id'),
        {'sqlite_autoincrement': True},
    )

    @property
    def tag_ids(self) -> List[int]:
        """
        Ids of the note's tags, ascending.
        """

        return sorted(tag.id for tag in self.tags)

    def __repr__(self) -> str:
        """
        Text representation of a note.
        """

        return f'<Note {self.id} (workspace {self.vault_id})>'


class NoteRevision(Base):
    """
    A saved state of a note's title and body.

    The newest revision always equals the note. Saves by the same actor
    within the revision window update the newest revision in place
    (`updated_at`), so `created_at` marks where a revision began.
    """

    __tablename__ = 'note_revisions'

    id = Column(Integer, primary_key=True)
    note_id = Column(Integer, ForeignKey('research_notes.id', ondelete='CASCADE'), nullable=False)

    title = Column(String(200), nullable=False)
    body = Column(Text, nullable=False)
    size = Column(Integer, nullable=False, default=0)
    actor = Column(String(8), nullable=False, default='user')

    created_at = Column(DateTime(timezone=True), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_note_revision_note', 'note_id', 'id'),
    )


class NoteLink(Base):
    """
    One object a note references, parsed from its body on save.

    `vault_id` is the note's vault, kept here so backlinks of an object
    are one indexed lookup.
    """

    __tablename__ = 'note_links'

    note_id = Column(Integer, ForeignKey('research_notes.id', ondelete='CASCADE'), primary_key=True)
    kind = Column(String(16), primary_key=True)
    object_id = Column(Integer, primary_key=True, autoincrement=False)
    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)

    __table_args__ = (
        Index('ix_note_link_object', 'vault_id', 'kind', 'object_id'),
    )
