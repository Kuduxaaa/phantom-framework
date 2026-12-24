"""
Fixed bounds of Asset Intelligence (`docs/guides/assets.md`).

They are constants on purpose: the backend enforces every value here,
whichever interface the request came through.
"""

MAX_ASSETS_PER_WORKSPACE = 50_000
"""
Assets that may exist; a sync or import past it skips new assets and
reports how many.
"""

MAX_ENDPOINTS_PER_HOST = 2_000
"""
Endpoint templates kept per host, so one noisy host cannot fill the
inventory.
"""

MAX_KEY_CHARS = 512
"""
Characters of a canonical key; longer keys end in a hash of the rest.
"""

MAX_VALUE_CHARS = 2_048
"""
Characters of an asset's display value.
"""

MAX_OBSERVATIONS_PER_SOURCE = 50
"""
Observation rows kept per asset and source kind. Further evidence still
counts (`observation_count`, `sources`) and moves `last_seen_at`.
"""

MAX_EVENTS_PER_ASSET = 100
"""
History entries kept per asset; the oldest are dropped first.
"""

MAX_CUSTOM_FIELDS = 32

MAX_CUSTOM_KEY_CHARS = 64

MAX_CUSTOM_VALUE_CHARS = 1_000

MAX_PARAMETERS_PER_ENDPOINT = 50
"""
Query parameter names remembered on one endpoint.
"""

MAX_VERSIONS_PER_TECHNOLOGY = 20

MAX_DETAIL_CHARS = 300
"""
Characters of one text value inside observation details.
"""

SYNC_BATCH = 500
"""
Flows read and committed per sync step.
"""

MAX_IMPORT_BYTES = 2 * 1024 * 1024

MAX_IMPORT_ROWS = 5_000

MAX_IMPORT_ERRORS = 100

IMPORT_PREVIEW_ROWS = 50

MAX_PAGE = 500

DEFAULT_PAGE = 100

MAX_BULK_IDS = 1_000

MAX_SEARCH_CHARS = 255

MAX_RELATIONS_READ = 200
"""
Relations returned with one asset (each direction).
"""

MAX_GRAPH_NODES = 500

DEFAULT_GRAPH_NODES = 200

MAX_GRAPH_EDGES = 2_000

MAX_GRAPH_DEPTH = 3

MAX_EXPORT_ASSETS = 50_000
