"""
Vault files (`docs/files/index.md`): metadata of the files a vault owns
and the revisions of their contents. Contents live in the managed
storage (`app.core.files.storage`), referenced by `storage_ref`.

A Markdown file can be backed by a research note (`note_id`). The note
body is then the file's only content: such a file has no stored bytes
and no rows in `file_revisions` (the note's revisions are its history),
its size and checksum follow the note on every save, and deleting the
note deletes the file row (ON DELETE CASCADE).

Folders are the vault's note folders: one tree for Notes and Files.
"""

from typing import List

from sqlalchemy import JSON, BigInteger, Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Table, false

from sqlalchemy.orm import relationship

from app.database import Base
from app.models.base import BaseModel


file_tags = Table(
    'file_tags',
    Base.metadata,
    Column('file_id', Integer, ForeignKey('vault_files.id', ondelete='CASCADE'), primary_key=True),
    Column('tag_id', Integer, ForeignKey('tags.id', ondelete='CASCADE'), primary_key=True, index=True),
)
"""
Tags of a file. Both sides cascade.
"""


class VaultFile(BaseModel):
    """
    One file of a vault.

    `name_key` is the case-folded name used for the per-folder uniqueness
    check. `revision` is the current revision number, `version` grows on
    every change (optimistic concurrency). `flags` lists what type
    detection noticed (`executable`, `script`, `active_content`,
    `mime_mismatch`); a `quarantined` file is never previewed as text or
    sent to an agent. `source` says how it arrived (`upload`, `created`,
    `duplicate`) and `origin` the uploaded name or the copied file.
    `actor` / `agent_id` name the last writer, `creator` /
    `creator_agent_id` the first. A trashed file (`trashed_at`) can be
    restored until it is purged; an archived file stays readable.
    """

    __tablename__ = 'vault_files'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)
    folder_id = Column(Integer, ForeignKey('note_folders.id', ondelete='SET NULL'), nullable=True)
    note_id = Column(Integer, ForeignKey('research_notes.id', ondelete='CASCADE'), nullable=True, unique=True)

    name = Column(String(255), nullable=False)
    name_key = Column(String(255), nullable=False)
    extension = Column(String(32), nullable=False, default='', server_default='')
    mime = Column(String(127), nullable=False)
    kind = Column(String(16), nullable=False)
    size = Column(BigInteger, nullable=False, default=0, server_default='0')
    sha256 = Column(String(64), nullable=False)
    storage_ref = Column(String(96), nullable=True)

    revision = Column(Integer, nullable=False, default=1, server_default='1')
    version = Column(Integer, nullable=False, default=1, server_default='1')
    flags = Column(JSON, nullable=False, default=list)
    quarantined = Column(Boolean, nullable=False, default=False, server_default=false())

    source = Column(String(16), nullable=False, default='upload', server_default='upload')
    origin = Column(String(255), nullable=True)
    pinned = Column(Boolean, nullable=False, default=False, server_default=false())

    actor = Column(String(8), nullable=False, default='user', server_default='user')
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    creator = Column(String(8), nullable=False, default='user', server_default='user')
    creator_agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)

    archived_at = Column(DateTime(timezone=True), nullable=True)
    trashed_at = Column(DateTime(timezone=True), nullable=True)

    tags = relationship('Tag', secondary=file_tags, lazy='selectin', order_by='Tag.id', passive_deletes=True)

    __table_args__ = (
        Index('ix_vault_file_folder', 'vault_id', 'folder_id', 'name_key'),
        Index('ix_vault_file_order', 'vault_id', 'updated_at', 'id'),
    )

    @property
    def tag_ids(self) -> List[int]:
        """
        Ids of the file's tags, ascending.
        """

        return sorted(tag.id for tag in self.tags)

    def __repr__(self) -> str:
        """
        Text representation of a file.
        """

        return f'<VaultFile {self.id} (workspace {self.vault_id})>'


class FileRevision(Base):
    """
    One stored state of a file's content.

    Revisions are immutable. `storage_ref` points at content-addressed
    bytes, so restoring or duplicating never copies them; contents are
    removed only when no revision references them any more.
    """

    __tablename__ = 'file_revisions'

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, ForeignKey('vault_files.id', ondelete='CASCADE'), nullable=False)
    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False)

    number = Column(Integer, nullable=False)
    size = Column(BigInteger, nullable=False)
    sha256 = Column(String(64), nullable=False)
    storage_ref = Column(String(96), nullable=False)
    mime = Column(String(127), nullable=False)
    message = Column(String(200), nullable=True)

    actor = Column(String(8), nullable=False, default='user')
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_file_revision_number', 'file_id', 'number', unique=True),
        Index('ix_file_revision_ref', 'vault_id', 'storage_ref'),
    )
