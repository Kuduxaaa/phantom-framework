"""
Fixed bounds and defaults of saved comparisons (`docs/guides/comparer.md`).

They are constants on purpose: the backend enforces every value here,
whichever interface the request came through.
"""

MAX_SAVED = 500
"""
Saved comparisons that may be kept (the working comparison is not
counted).
"""

MAX_TITLE_CHARS = 200
"""
Characters of a comparison title.
"""

MAX_NOTE_CHARS = 4000
"""
Characters of a comparison note.
"""

MAX_IGNORED_HEADERS = 100
"""
Header names a comparison may leave out of the diff.
"""

MAX_HEADER_NAME_CHARS = 128
"""
Characters of one ignored header name.
"""

DEFAULT_IGNORED = (
    'date', 'age', 'expires', 'last-modified', 'cf-ray', 'x-request-id',
    'x-amzn-requestid', 'report-to', 'nel', 'server-timing',
)
"""
Headers that change on every response and are left out by default, the
same list the interface starts with.
"""
