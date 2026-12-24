"""
Saved view schemas.
"""

from typing import Any, Dict, Optional

from pydantic import BaseModel

from app.models import ViewModule
from app.schemas.annotations.fields import Columns, ViewName
from app.schemas.common import Schema, UTCDateTime


class ViewCreate(Schema):
    """
    Payload for saving a view.

    `query` is validated by the service against the module's versioned
    schema (`app.schemas.annotations.view_query`).
    """

    module:  ViewModule = ViewModule.HISTORY
    name:    ViewName
    query:   Dict[str, Any]
    columns: Columns = None
    pinned:  bool = False


class ViewUpdate(Schema):
    """
    Payload for changing a view; omitted fields are unchanged, and
    `columns: null` removes the layout.
    """

    name:    Optional[ViewName] = None
    query:   Optional[Dict[str, Any]] = None
    columns: Columns = None
    pinned:  Optional[bool] = None


class ViewRead(BaseModel):
    """
    Saved view as returned by the API.
    """

    id:         int
    module:     ViewModule
    name:       str
    query:      Dict[str, Any]
    columns:    Optional[Any] = None
    pinned:     bool
    created_at: Optional[UTCDateTime] = None
    updated_at: Optional[UTCDateTime] = None
