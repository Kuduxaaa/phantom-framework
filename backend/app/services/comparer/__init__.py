"""
Comparer use cases (`docs/guides/comparer.md`), shared by REST and MCP.

The backend keeps comparisons as research objects of a workspace; the diff
itself is computed by the interface from the two flows.

| Module | Concern |
|---|---|
| `access` | Ownership checks, flow references, reads and events |
| `comparison_service` | Working comparison; saved list, create, read, change, delete |
| `views` | API representations and kept flow references |
"""

from app.services.comparer.access import DELETED_EVENT, UPDATED_EVENT
from app.services.comparer.comparison_service import ComparerService


__all__ = [
    'DELETED_EVENT',
    'UPDATED_EVENT',
    'ComparerService',
]
