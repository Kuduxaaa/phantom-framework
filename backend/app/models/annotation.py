import enum

from typing import List

from sqlalchemy import (
    Boolean,
    Column,
    Enum as SaEnum,
    ForeignKey,
    Integer,
    Table,
    Text,
    UniqueConstraint,
    false,
)

from sqlalchemy.orm import relationship

from app.database import Base
from app.models.base import BaseModel


class AnnotationKind(str, enum.Enum):
    """
    The research objects an annotation can describe.
    """

    FLOW    = 'flow'
    TARGET  = 'target'
    FINDING = 'finding'
    ASSET   = 'asset'


class AnnotationActor(str, enum.Enum):
    """
    Who wrote an annotation last: the user (interface, REST) or an agent
    (MCP).
    """

    USER  = 'user'
    AGENT = 'agent'


annotation_tags = Table(
    'annotation_tags',
    Base.metadata,
    Column('annotation_id', Integer, ForeignKey('annotations.id', ondelete='CASCADE'), primary_key=True),
    Column('tag_id', Integer, ForeignKey('tags.id', ondelete='CASCADE'), primary_key=True, index=True),
)
"""
Tags of an annotation. Both sides cascade, so deleting a tag or an
annotation removes its links in the same statement.
"""


class Annotation(BaseModel):
    """
    The user's knowledge about one research object: a bookmark, a note
    and tags.

    There is at most one annotation per object. `object_id` is a
    polymorphic reference (a flow, target, finding or asset id) that SQL cannot
    enforce, so the service checks that the object exists in the same
    workspace and deletes the annotation in the same transaction as the
    object. An annotation with no bookmark, note or tag is deleted.
    """

    __tablename__ = 'annotations'

    object_kind = Column(SaEnum(AnnotationKind), nullable=False)
    object_id = Column(Integer, nullable=False)

    bookmarked = Column(Boolean, nullable=False, default=False, server_default=false())
    note = Column(Text, nullable=True)
    actor = Column(SaEnum(AnnotationActor), nullable=False, default=AnnotationActor.USER)

    tags = relationship('Tag', secondary=annotation_tags, lazy='selectin', order_by='Tag.id', passive_deletes=True)

    __table_args__ = (
        UniqueConstraint('object_kind', 'object_id', name='uq_annotation_object'),
    )

    @property
    def tag_ids(self) -> List[int]:
        """
        Ids of the annotation's tags, ascending.
        """

        return [tag.id for tag in self.tags]

    @property
    def empty(self) -> bool:
        """
        Whether the annotation carries nothing and should be deleted.
        """

        return not self.bookmarked and not self.note and not self.tags

    def __repr__(self) -> str:
        """
        Text representation of an annotation.
        """

        return f'<Annotation {self.object_kind} {self.object_id}>'
