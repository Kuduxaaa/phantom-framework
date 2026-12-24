"""
Fixed bounds of the Repeater (`docs/guides/repeater.md`).

They are constants on purpose: the backend enforces every value here,
whichever interface the request came through.
"""

MAX_OPEN_TABS = 200
"""
Open tabs that may be kept.
"""

MAX_CLOSED_TABS = 100
"""
Closed tabs kept for reopening; closing another one deletes
the oldest closed tab and its send history.
"""

MAX_SENDS_PER_TAB = 500
"""
Sends kept per tab; older ones are pruned after each send. The flows
they produced stay in history.
"""

MAX_DRAFT_CHARS = 10_000_000
"""
Characters of a draft request, the same bound as a replay body.
"""

MAX_NAME_CHARS = 255

MAX_NOTE_CHARS = 4_000

MAX_LINE_CHARS = 2_048
"""
Characters of the request line shown in tab summaries.
"""

MIN_TIMEOUT = 1
MAX_TIMEOUT = 300
DEFAULT_TIMEOUT = 30

MAX_REDIRECTS = 5
"""
Redirects followed per send when `follow_redirects` is on.
"""

DEFAULT_CLOSED_LIST = 20
MAX_CLOSED_LIST = MAX_CLOSED_TABS

DEFAULT_SEND_PAGE = 50
MAX_SEND_PAGE = 200
