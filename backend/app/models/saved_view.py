import enum

from sqlalchemy import Boolean, Column, Enum as SaEnum, Index, JSON, String, false

from app.models.base import BaseModel


class ViewModule(str, enum.Enum):
    """
    Modules whose filters can be saved as a view.
    """

    HISTORY = 'history'


class SavedView(BaseModel):
    """
    A named, reusable filter of one module.

    `query` is versioned (`{"v": 1, ...}`) and validated by the service for
    its module; the backend evaluates it (`view_id` on history). `columns`
    is an optional table layout the interface restores as given.
    """

    __tablename__ = 'saved_views'

    module = Column(SaEnum(ViewModule), nullable=False)
    name = Column(String(64), nullable=False)
    query = Column(JSON, nullable=False)
    columns = Column(JSON, nullable=True)
    pinned = Column(Boolean, nullable=False, default=False, server_default=false())

    __table_args__ = (
        Index('ix_saved_view_module', 'module'),
    )

    def __repr__(self) -> str:
        """
        Text representation of a saved view.
        """

        return f'<SavedView {self.module} "{self.name}">'
