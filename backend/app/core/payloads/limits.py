"""
Resource limits of payload collections.

The backend enforces every limit here, whichever interface the request
came through (REST, MCP). They are constants on purpose: a limit that an
agent or a stale client could raise is not a limit. `docs/guides/payloads.md`
documents them.
"""

from typing import Tuple


MAX_COLLECTIONS_PER_SCOPE = 1_000
"""
Collections one owner (a workspace, or the global library) may hold.
"""

MAX_ITEMS_PER_COLLECTION = 500_000
"""
Items in one collection.
"""

MAX_ITEM_LENGTH = 65_536
"""
Characters in one item.
"""

MAX_IMPORT_BYTES = 10 * 1024 * 1024
"""
Bytes of one import (decoded content, before splitting).
"""

MAX_BATCH_ITEMS = 10_000
"""
Items in one append or batch edit, and ids in one selection.
"""

MAX_SELECTION_RANGES = 100
"""
Index ranges in one selection.
"""

MAX_PAGE_SIZE = 1_000
"""
Items in one page of a collection.
"""

MAX_PREVIEW_ITEMS = 200
"""
Items an import preview returns.
"""

MAX_NAME_LENGTH = 255

MAX_DESCRIPTION_LENGTH = 4_000

MAX_CATEGORY_LENGTH = 48

MAX_TAGS = 32

MAX_TAG_LENGTH = 48

MAX_SOURCE_REF_LENGTH = 255

POSITION_GAP = 1_024
"""
Distance between the ordering keys of consecutive appended items, so
items can be inserted between them without renumbering.
"""

SUGGESTED_CATEGORIES: Tuple[str, ...] = (
    'xss',
    'sqli',
    'ssti',
    'ssrf',
    'lfi',
    'rce',
    'xxe',
    'open-redirect',
    'auth',
    'idor',
    'headers',
    'fuzzing',
    'wordlist',
    'usernames',
    'passwords',
)
"""
Categories the interface suggests. Any short text is accepted.
"""
