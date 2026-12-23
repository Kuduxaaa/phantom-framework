"""
Repeater as pure logic (`docs/guides/repeater.md`).

| Module | Concern |
|---|---|
| `changes` | What one send changed since the one before it |
| `draft` | A tab's raw request and target turned into what is sent |
| `limits` | Fixed bounds of tabs, drafts and send history |

Nothing here touches the network or the database.
"""

from app.core.repeater.changes import changes
from app.core.repeater.draft import Draft, outgoing, request_line


__all__ = [
    'Draft',
    'changes',
    'outgoing',
    'request_line',
]
