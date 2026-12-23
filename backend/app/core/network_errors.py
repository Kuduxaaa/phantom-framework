"""
A network failure in words.

httpx leaves the text of many errors empty (`ReadTimeout`, a dropped
connection), so an exchange recorded with `ReadTimeout:` said nothing.
The class name is kept, since it is what people search for, and what
happened follows it.
"""

from typing import Optional


TIMEOUTS = {
    'ConnectTimeout': 'could not connect',
    'ReadTimeout':    'no answer',
    'WriteTimeout':   'the request could not be written',
    'PoolTimeout':    'no free connection',
}

PLAIN = {
    'ConnectError':        'the connection failed',
    'ReadError':           'the connection was closed while reading the response',
    'WriteError':          'the connection was closed while sending the request',
    'RemoteProtocolError': 'the server did not answer with valid HTTP',
    'LocalProtocolError':  'the request is not valid HTTP',
}


def _reason(error: BaseException) -> str:
    """
    The first text found on an error or on what caused it.
    """

    seen = set()
    current: Optional[BaseException] = error

    while current is not None and id(current) not in seen:
        seen.add(id(current))
        text = (getattr(current, 'strerror', None) or str(current)).strip()

        if text:
            return text

        current = current.__cause__ or current.__context__

    return ''


def network_failure(error: BaseException, timeout: Optional[float] = None) -> str:
    """
    What a failed exchange records.

    Args:
        error: The exception.
        timeout: The time limit that applied, in seconds.

    Returns:
        `ClassName: what happened`, never an empty reason.
    """

    name = error.__class__.__name__

    if name in TIMEOUTS:
        return f'{name}: {TIMEOUTS[name]}' + (f' within {timeout:g} s' if timeout else '')

    return f'{name}: {_reason(error) or PLAIN.get(name, "no reason given")}'
