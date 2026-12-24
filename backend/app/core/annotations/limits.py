"""
Resource limits of tags, annotations and saved views.

The backend enforces every limit here, whichever interface the request
came through (REST, MCP). They are constants on purpose: a limit that an
agent or a stale client could raise is not a limit. `docs/guides/annotations.md`
documents them.
"""


MAX_TAGS_PER_WORKSPACE = 500
"""
Tags that may exist.
"""

MAX_TAG_NAME_LENGTH = 48

MAX_TAGS_PER_ANNOTATION = 32
"""
Tags on one object.
"""

MAX_NOTE_LENGTH = 4_000
"""
Characters in one note (Markdown).
"""

MAX_BATCH_IDS = 1_000
"""
Objects in one batch change or one batch read.
"""

MAX_VIEWS_PER_MODULE = 200
"""
Saved views that may exist for one module.
"""

MAX_VIEW_NAME_LENGTH = 64

MAX_COLUMNS_BYTES = 16_384
"""
Size of a saved view's column layout, as compact JSON.
"""

MAX_QUERY_HOSTS = 100
"""
Hosts in one history query (a saved view or the filters of a request).
"""

MAX_QUERY_METHODS = 16

MAX_QUERY_TAGS = 32

MAX_SEARCH_LENGTH = 255
