import enum

from sqlalchemy import Column, Enum as SaEnum, Index, String

from app.models.base import BaseModel


class TagColor(str, enum.Enum):
    """
    The fixed tag palette.

    A small set on purpose, so every tag stays legible on the Kuro theme;
    the interface maps each name to its own tokens.
    """

    GRAY   = 'gray'
    RED    = 'red'
    ORANGE = 'orange'
    AMBER  = 'amber'
    GREEN  = 'green'
    TEAL   = 'teal'
    BLUE   = 'blue'
    VIOLET = 'violet'
    PINK   = 'pink'


class Tag(BaseModel):
    """
    A workspace-scoped label for research objects.

    Names are unique, compared case-insensitively by the
    service; tags never cross workspace. Deleting the workspace deletes its tags,
    and deleting a tag removes it from every annotation.
    """

    __tablename__ = 'tags'

    name = Column(String(48), nullable=False)
    color = Column(SaEnum(TagColor), nullable=False, default=TagColor.GRAY)

    __table_args__ = (
        Index('ix_tag_name', 'name'),
    )

    def __repr__(self) -> str:
        """
        Text representation of a tag.
        """

        return f'<Tag {self.name}>'
