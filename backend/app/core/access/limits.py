"""
Bounds of an access check.
"""

MAX_ROWS = 200
"""
Most different requests one check sends.
"""

MAX_FLOWS = 1_000
"""
Most history requests one check is asked about, before duplicates and
requests that cannot be checked are left out.
"""

MAX_ACCOUNTS = 12

MAX_RUNS = 100
"""
Checks kept per vault; the oldest finished ones are dropped.
"""

MAX_RUNNING = 2

DEFAULT_RATE = 5.0

MAX_RATE = 20.0

AGENT_MAX_RATE = 10.0

ROW_CONCURRENCY = 4

TIMEOUT = 30

RATE_LIMIT_WAIT = 10.0
"""
Longest pause, in seconds, before a request the server answered with
"too many requests" is sent once more.
"""
