"""
Files attached to findings and reports as evidence
(`docs/design/file-attachments.md`).

An attachment links a workspace file to one object without copying bytes
and pins the revision that was evidence. It keeps the file's name, size,
SHA-256 and type as they were, so the object still shows its evidence
after the file is deleted for good (`file_id` is then null). The object
id carries no foreign key, like report sources; attachments are removed
with their object by the services that delete it.
"""

from sqlalchemy import BigInteger, Column, DateTime, ForeignKey, Index, Integer, String

from app.database import Base


class FileAttachment(Base):
    """
    One file attached to one finding or report.

    `revision` is the pinned file revision, null for a note's file (its
    history is the note's). `note` is optional text shown with the
    attachment. `actor` / `agent_id` name who attached it.
    """

    __tablename__ = 'file_attachments'

    id = Column(Integer, primary_key=True)
    file_id = Column(Integer, ForeignKey('research_files.id', ondelete='SET NULL'), nullable=True)

    object_kind = Column(String(16), nullable=False)
    object_id = Column(Integer, nullable=False)

    revision = Column(Integer, nullable=True)
    name = Column(String(255), nullable=False)
    size = Column(BigInteger, nullable=False)
    sha256 = Column(String(64), nullable=False)
    mime = Column(String(127), nullable=False)
    note = Column(String(200), nullable=True)
    app_version = Column(String(16), nullable=True)

    actor = Column(String(8), nullable=False, default='user')
    agent_id = Column(Integer, ForeignKey('agents.id', ondelete='SET NULL'), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index('ix_file_attachment_object', 'object_kind', 'object_id'),
        Index('ix_file_attachment_file', 'file_id', 'object_kind', 'object_id', unique=True),
    )

    def __repr__(self) -> str:
        """
        Text representation of an attachment.
        """

        return f'<FileAttachment {self.id} file {self.file_id} on {self.object_kind} {self.object_id}>'
