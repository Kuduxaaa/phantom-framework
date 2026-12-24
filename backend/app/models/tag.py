import enum

from sqlalchemy import Column, Enum as SaEnum, ForeignKey, Index, Integer, String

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
    A vault-scoped label for research objects.

    Names are unique per vault, compared case-insensitively by the
    service; tags never cross vaults. Deleting the vault deletes its tags,
    and deleting a tag removes it from every annotation.
    """

    __tablename__ = 'tags'

    vault_id = Column(Integer, ForeignKey('vaults.id', ondelete='CASCADE'), nullable=False, index=True)

    name = Column(String(48), nullable=False)
    color = Column(SaEnum(TagColor), nullable=False, default=TagColor.GRAY)

    __table_args__ = (
        Index('ix_tag_vault_name', 'vault_id', 'name'),
    )

    def __repr__(self) -> str:
        """
        Text representation of a tag.
        """

        return f'<Tag {self.name} (workspace {self.vault_id})>'
