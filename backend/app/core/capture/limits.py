"""
Bounds of the capture and retention settings (`docs/guides/proxy/capture.md`).

Capture settings are read on the proxy's hot path and retention runs
against whole workspace, so every value a client can set has a hard range.
"""

KIB = 1024
MIB = 1024 * KIB
GIB = 1024 * MIB

CAPTURE_SETTING   = 'proxy.capture'
RETENTION_SETTING = 'proxy.retention'

MAX_CAPTURE_RULES = 200

MIN_BODY_BYTES = 1 * KIB
MAX_BODY_BYTES = 64 * MIB

DEFAULT_MEMORY_BUDGET = 128 * MIB
MIN_MEMORY_BUDGET     = 1 * MIB
MAX_MEMORY_BUDGET     = 4 * GIB

DEFAULT_WS_MAX_FRAMES = 10_000
MAX_WS_FRAMES         = 1_000_000

DEFAULT_WS_MAX_BYTES = 32 * MIB
MAX_WS_BYTES         = 4 * GIB

MAX_RETAINED_FLOWS      = 100_000_000
MAX_RETAINED_BODY_BYTES = 1024 * GIB
MAX_RETENTION_DAYS      = 36_500

DEFAULT_PRUNE_INTERVAL = 10
MIN_PRUNE_INTERVAL     = 1
MAX_PRUNE_INTERVAL     = 1440

PRUNE_PAGE  = 1000
DELETE_PAGE = 500
