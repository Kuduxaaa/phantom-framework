"""
A server on a raw socket: it keeps exactly the bytes that arrived and
answers every connection with the same bytes.
"""

import socket
import threading

from contextlib import contextmanager
from typing import Iterator, List


ANSWER = b'HTTP/1.1 200 OK\r\nX-MiXed: yes\r\nContent-Length: 2\r\n\r\nok'


class Recorder:
    """
    What the raw server received, and what it answers.
    """

    def __init__(self, answer: bytes):
        self.answer = answer
        self.received: List[bytes] = []
        self.port = 0


@contextmanager
def raw_server(answer: bytes = ANSWER) -> Iterator[Recorder]:
    """
    Serve one canned answer to every connection.
    """

    recorder = Recorder(answer)
    listener = socket.create_server(('127.0.0.1', 0))
    recorder.port = listener.getsockname()[1]

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()

            except OSError:
                return

            with connection:
                connection.settimeout(0.3)
                data = b''

                try:
                    while block := connection.recv(65536):
                        data += block

                except OSError:
                    pass

                recorder.received.append(data)
                connection.sendall(recorder.answer)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    try:
        yield recorder

    finally:
        listener.close()
        thread.join(2)
