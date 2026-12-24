"""
Fixed bounds and quotas of Intruder attacks (`docs/guides/intruder.md`).

They are constants on purpose: a quota that an agent or a stale client
could raise is not a quota. The backend enforces every value here,
whichever interface the request came through.
"""

KIB = 1024
MIB = 1024 * KIB


MAX_REQUESTS = 100_000
"""
Requests one attack may send.
"""

AGENT_MAX_REQUESTS = 10_000
"""
Requests one attack may send when an agent starts it.
"""

MAX_RUNNING_PER_WORKSPACE = 2
"""
Attacks running at once.
"""

GLOBAL_RATE = 100.0
"""
Requests per second across every running attack of the workstation.
"""

AGENT_MAX_RATE = 10.0
"""
Requests per second of an attack an agent starts.
"""

MIN_RATE = 0.5
MAX_RATE = 50.0
DEFAULT_RATE = 10.0

MIN_CONCURRENCY = 1
MAX_CONCURRENCY = 20
DEFAULT_CONCURRENCY = 4

MAX_JITTER_MS = 10_000

MIN_TIMEOUT = 1
MAX_TIMEOUT = 120
DEFAULT_TIMEOUT = 30

MAX_RETRIES = 5
DEFAULT_RETRIES = 1

MAX_REDIRECTS = 5
"""
Redirects followed per request when `follow_redirects` is on.
"""

MAX_ATTACKS_PER_WORKSPACE = 1_000
"""
Attacks that may be kept.
"""

MAX_NAME_LENGTH = 255

MAX_TEMPLATE_CHARS = 1_000_000
"""
Characters of a marked request template.
"""

MAX_POSITIONS = 32
"""
Insertion points in one template.
"""

MAX_INLINE_ITEMS = 10_000
"""
Values of an inline payload list.
"""

MAX_INLINE_CHARS = 1_000_000
"""
Characters of all values of an inline payload list together.
"""

MAX_PAYLOAD_CHARS = 65_536
"""
Characters of one payload value, before and after processing.
"""

MAX_STEPS = 16
"""
Processing steps of one payload set.
"""

MAX_STEP_CHARS = 4_096
"""
Characters of a processing step argument (prefix, replacement, ...).
"""

MAX_MATCHERS = 32

MAX_STATUS_VALUES = 32

MAX_FORMAT_CHARS = 32
"""
Characters of a number format specification.
"""

COLLECTION_CACHE_ITEMS = 10_000
"""
A collection with at most this many items is read once per run and
kept in memory; larger ones are read a page at a time.
"""

COLLECTION_CACHE_BYTES = 8 * MIB

COLLECTION_PAGE = 500

FLUSH_INTERVAL = 0.25
"""
Seconds between writes of finished results.
"""

FLUSH_ROWS = 200
"""
Finished results that trigger a write before the interval ends.
"""

EVENT_INTERVAL = 0.5
"""
Least seconds between two progress `attack.updated` events of one attack.
"""

RATE_WINDOW = 2.0
"""
Seconds over which the reported request rate is measured.
"""

STOP_GRACE = 5.0
"""
Seconds a stopping workstation waits for an attack to write its results.
"""

PAGE_DEFAULT = 100
PAGE_MAX = 1_000

SEARCH_MAX = 256

EXPORT_PAGE = 500

MCP_PAGE_MAX = 200
