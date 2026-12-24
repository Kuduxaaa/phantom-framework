"""
Fixed bounds of the research notebook (`docs/guides/notes.md`).

They are constants on purpose: the backend enforces every value here,
whichever interface the request came through. Going over one fails with
`invalid_value` and stores nothing.
"""

MAX_BODY_BYTES = 1_048_576
"""
UTF-8 bytes of one note body (1 MiB).
"""

MAX_TITLE_CHARS = 200

MAX_NOTES_PER_WORKSPACE = 10_000

MAX_LINKS_PER_NOTE = 500
"""
Distinct `[[kind:id]]` references one note may hold.
"""

MAX_TAGS_PER_NOTE = 32

MAX_FOLDERS_PER_WORKSPACE = 500

MAX_FOLDER_DEPTH = 8
"""
Levels of nested folders, the top level counting as one.
"""

MAX_FOLDER_NAME_CHARS = 100

REVISION_WINDOW_SECONDS = 60
"""
Saves by the same actor within this many seconds of the newest
revision's creation update that revision instead of adding one, so
autosave every second does not flood the history.
"""

MAX_REVISIONS_PER_NOTE = 200

MAX_REVISION_BYTES_PER_NOTE = 32 * 1_048_576
"""
Body bytes all revisions of one note may keep; the oldest are dropped
first, the newest is always kept.
"""

DEFAULT_PAGE = 50
MAX_PAGE = 200

MAX_SEARCH_TERMS = 8
MAX_SEARCH_CHARS = 200

MAX_BACKLINKS = 500

MAX_GRAPH_EDGES = 5_000

MAX_EXPORT_NOTES = 1_000

MAX_EXPORT_BYTES = 32 * 1_048_576
"""
Body bytes one export may bundle.
"""

EXCERPT_CHARS = 240
