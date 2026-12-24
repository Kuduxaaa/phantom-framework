"""
Fixed bounds of workspace files (`docs/files/index.md`).

Sizes that depend on the installation (largest file, workspace quota,
revision retention) are settings (`FILES_*` in `app.config`); the bounds
here are constants the backend enforces whichever interface a request
came through.
"""

MAX_NAME_BYTES = 255
"""
UTF-8 bytes of one file name.
"""

MAX_NAME_INPUT_CHARS = 1_024
"""
Characters a name or path argument may carry before it is checked.
"""

MAX_EXTENSION_CHARS = 32

MAX_FILES_PER_WORKSPACE = 50_000

MAX_TAGS_PER_FILE = 32

MAX_TEXT_BYTES = 8 * 1_048_576
"""
UTF-8 bytes of text saved through the JSON text endpoints and tools.
"""

MAX_READ_TEXT_BYTES = 16 * 1_048_576
"""
Largest stored file whose text can be read as a whole (previews and
agent reads are sliced from it).
"""

MAX_PREVIEW_TEXT_BYTES = 1_048_576

MAX_PREVIEW_BINARY_BYTES = 65_536
"""
Bytes one binary preview returns, for the interface's hex view.
"""

MAX_AGENT_READ_CHARS = 100_000
"""
Characters one agent read returns; continue with `offset`.
"""

MAX_MESSAGE_CHARS = 200
"""
Characters of a revision's change description.
"""

SNIFF_BYTES = 8_192
"""
Bytes read from the start of a file to recognise its type.
"""

CHUNK_BYTES = 1_048_576

DEFAULT_PAGE = 100
MAX_PAGE = 500

MAX_SEARCH_CHARS = 200
MAX_SEARCH_TERMS = 8

LARGEST_LISTED = 10
"""
Files named in the storage statistics' largest-files list.
"""

STARTER_FOLDERS = ('Research', 'Evidence', 'Payloads', 'Notes', 'Reports', 'Scripts', 'Documents', 'Attachments')
"""
Optional top-level folders offered to a new workspace; never imposed.
"""
