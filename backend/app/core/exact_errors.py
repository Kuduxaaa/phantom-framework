"""
How an exact exchange fails (`app/core/exact_http.py`). The class name is
part of what a failed exchange records, like the names httpx uses.
"""


class ExactError(Exception):
    """
    A failed exchange; the text says why.
    """


class ConnectError(ExactError):
    """
    No connection to the server.
    """


class ConnectTimeout(ExactError):
    """
    No connection in time.
    """


class ReadTimeout(ExactError):
    """
    No (complete) answer in time.
    """


class ReadError(ExactError):
    """
    The connection ended early.
    """


class RemoteProtocolError(ExactError):
    """
    The answer is not the HTTP version that was asked for.
    """


class TooManyRedirects(ExactError):
    """
    More redirects than allowed.
    """
