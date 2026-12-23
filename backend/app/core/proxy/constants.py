"""
Proxy constants.
"""

BUFFER_SIZE = 65536

CONNECT_TIMEOUT = 5.0
READ_TIMEOUT    = 30.0
TOTAL_TIMEOUT   = 300.0

DEFAULT_PROXY_HOST = '127.0.0.1'
DEFAULT_PROXY_PORT = 8080
DEFAULT_BODY_LIMIT = 512 * 1024

DECODE_LIMIT       = 8 * 1024 * 1024

PLAIN_REQUEST_LIMIT = 256 * 1024 * 1024
"""
Largest request body the plain HTTP path accepts: it reads the body
before relaying (rules and intercept may change it). Tunnelled requests
are streamed and not bounded here; larger plain requests get a 413.
"""
ZSTD_WINDOW_LOG    = 23
SNIFF_WINDOW       = 1024

HOLD_TIMEOUT       = 300.0
DECIDED_MEMORY     = 1024

HOP_BY_HOP_HEADERS = frozenset({
    'connection',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'te',
    'trailers',
    'transfer-encoding',
    'upgrade',
})
