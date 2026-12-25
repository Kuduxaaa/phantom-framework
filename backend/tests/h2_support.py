"""
An HTTP/2 server over TLS for proxy tests.

Runs its own event loop in a thread. Every stream gets a JSON echo of
its method, path, headers and the start of its body, except `/stream`,
which answers in three slow DATA frames followed by trailers, like a gRPC
call, `/moved`, which redirects to `/landed`, and `/reset`, which resets
the stream. Each
request it received is kept in `received`, and `connections` counts the
TLS connections that negotiated `h2`. A connection that chose HTTP/1.1
is answered once over HTTP/1.1.
"""

import asyncio
import json
import ssl
import threading

from contextlib import contextmanager
from typing import Dict, Iterator, List

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import DataReceived, RequestReceived, StreamEnded

from app.core.proxy.certs import CertManager


CHUNKS = [b'first ', b'second ', b'third']


class H2Server:
    """
    Attributes:
        url: Base URL.
        ca_file: CA that signed its certificate.
        received: One dict per request: method, path, headers, body.
        connections: TLS connections that chose h2.
    """

    def __init__(self, url: str, ca_file: str):
        self.url = url
        self.ca_file = ca_file
        self.received: List[Dict] = []
        self.connections = 0


async def serve_http1(server: H2Server, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """
    One HTTP/1.1 request on a connection that did not choose h2.
    """

    try:
        head = await reader.readuntil(b'\r\n\r\n')
        lines = head.decode('latin-1').split('\r\n')
        method, path, _version = lines[0].split(' ', 2)
        headers = {name.strip().lower(): value.strip() for name, _sep, value in (line.partition(':') for line in lines[1:] if line)}
        body = await reader.readexactly(int(headers.get('content-length', '0') or 0))
        server.received.append({'method': method, 'path': path, 'headers': headers, 'body': body})
        payload = json.dumps({'method': method, 'path': path, 'body': body.decode('utf-8', 'replace'), 'headers': headers, 'version': 'HTTP/1.1'}).encode()
        writer.write(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ' + str(len(payload)).encode() + b'\r\n\r\n' + payload)
        await writer.drain()

    except (ConnectionError, OSError, asyncio.IncompleteReadError, ValueError):
        pass

    finally:
        writer.close()


async def serve_connection(server: H2Server, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    tls = writer.get_extra_info('ssl_object')

    if tls is None or tls.selected_alpn_protocol() != 'h2':
        await serve_http1(server, reader, writer)
        return

    server.connections += 1
    conn = H2Connection(H2Configuration(client_side=False, header_encoding='utf-8'))
    conn.initiate_connection()
    writer.write(conn.data_to_send())
    streams: Dict[int, Dict] = {}

    async def answer(stream_id: int, request: Dict) -> None:
        if request['path'] in ('/reset', '/moved'):
            if request['path'] == '/reset':
                conn.reset_stream(stream_id, error_code=ErrorCodes.REFUSED_STREAM)

            else:
                conn.send_headers(stream_id, [(':status', '302'), ('location', '/landed')], end_stream=True)

            writer.write(conn.data_to_send())
            await writer.drain()
            return

        if request['path'] == '/stream':
            conn.send_headers(stream_id, [(':status', '200'), ('content-type', 'application/grpc')])
            writer.write(conn.data_to_send())

            for chunk in CHUNKS:
                await asyncio.sleep(0.1)
                conn.send_data(stream_id, chunk)
                writer.write(conn.data_to_send())
                await writer.drain()

            conn.send_headers(stream_id, [('grpc-status', '0')], end_stream=True)
            writer.write(conn.data_to_send())
            await writer.drain()
            return

        body = json.dumps({'method': request['method'], 'path': request['path'], 'body': request['body'][:1000].decode('utf-8', 'replace'), 'headers': request['headers']}).encode()
        conn.send_headers(stream_id, [(':status', '200'), ('content-type', 'application/json'), ('content-length', str(len(body))), ('x-server', 'h2-test')])
        conn.send_data(stream_id, body, end_stream=True)
        writer.write(conn.data_to_send())
        await writer.drain()

    try:
        while True:
            data = await reader.read(65536)

            if not data:
                break

            for event in conn.receive_data(data):
                if isinstance(event, RequestReceived):
                    headers = dict(event.headers)
                    streams[event.stream_id] = {'method': headers.get(':method'), 'path': headers.get(':path'), 'headers': {k: v for k, v in event.headers if not k.startswith(':')}, 'body': b''}

                elif isinstance(event, DataReceived):
                    streams[event.stream_id]['body'] += event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)

                elif isinstance(event, StreamEnded):
                    request = streams.pop(event.stream_id)
                    server.received.append(request)
                    asyncio.ensure_future(answer(event.stream_id, request))

            writer.write(conn.data_to_send())
            await writer.drain()

    except (ConnectionError, OSError):
        pass

    finally:
        writer.close()


@contextmanager
def h2_server(ca_dir: str) -> Iterator[H2Server]:
    """
    Run the server on a free port of 127.0.0.1.
    """

    certs = CertManager(ca_dir)
    context: ssl.SSLContext = certs.get_context('127.0.0.1', http2=True)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    holder: Dict = {}

    def run() -> None:
        asyncio.set_event_loop(loop)

        async def start() -> None:
            listener = await asyncio.start_server(lambda r, w: serve_connection(holder['server'], r, w), '127.0.0.1', 0, ssl=context)
            holder['listener'] = listener
            holder['server'] = H2Server(f'https://127.0.0.1:{listener.sockets[0].getsockname()[1]}', certs.ca_cert_path)
            ready.set()

        loop.run_until_complete(start())
        loop.run_forever()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    ready.wait(10)

    try:
        yield holder['server']

    finally:
        loop.call_soon_threadsafe(holder['listener'].close)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
