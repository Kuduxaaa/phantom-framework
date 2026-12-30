"""
A benchmark target served in-process on the loopback interface.

Phantom's own benchmark runs its detectors against web applications whose
weaknesses are known in advance (`app.bench.targets`). Each target is a small
`aiohttp` application served on a random `127.0.0.1` port in a thread of its
own, so a whole suite can be stood up and torn down from one process without a
container or a network. Every request the target answers is counted, so a run
can report how much traffic a result cost.

Only loopback is ever bound, and the applications exist solely to be scanned:
they serve no real data and reach no real host.
"""

import asyncio
import threading

from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, Iterator, List, Union

from aiohttp import web


ReturnsResponse = Union[web.StreamResponse, Awaitable[web.StreamResponse]]

Handler = Callable[['Served', web.Request], ReturnsResponse]

BODY_TEXT = web.RequestKey('body_text', str)
"""
The request body, read once in the route and kept for the handler, so a
handler stays a plain synchronous function.
"""


@dataclass
class Served:
    """
    A running benchmark target.

    Attributes:
        name: The target's machine name.
        mode: `vulnerable` or `hardened`.
        port: The loopback port it listens on (0 until it is up).
        requests: Every request line it has answered, `METHOD path?query`.
        host: The loopback address it listens on.
    """

    name:     str
    mode:     str
    port:     int = 0
    requests: List[str] = field(default_factory=list)
    host:     str = '127.0.0.1'

    @property
    def url(self) -> str:
        return f'http://{self.host}:{self.port}'

    def count(self) -> int:
        return len(self.requests)


@contextmanager
def serving(name: str, mode: str, handler: Handler, host: str = '127.0.0.1') -> Iterator[Served]:
    """
    Serve one target on its own event loop in its own thread, yielding it
    once it is listening and tearing it down on exit.

    Args:
        name: The target's machine name.
        mode: `vulnerable` or `hardened`, passed to the handler.
        handler: Answers a request given the running target. It may be a
            plain function or a coroutine function; the request body, when
            there is one, is already read into `request[BODY_TEXT]`.
        host: The loopback address to listen on.
    """

    served = Served(name=name, mode=mode, host=host)
    loop = asyncio.new_event_loop()
    ready = threading.Event()
    state: Dict[str, Any] = {}

    async def route(request: web.Request) -> web.StreamResponse:
        served.requests.append(f'{request.method} {request.path_qs}')

        if request.body_exists:
            request[BODY_TEXT] = await request.text()

        response = handler(served, request)

        return await response if asyncio.iscoroutine(response) else response

    async def start() -> None:
        app = web.Application()
        app.router.add_route('*', '/{tail:.*}', route)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, host, 0)
        await site.start()
        state['runner'] = runner
        served.port = site._server.sockets[0].getsockname()[1]

    def run() -> None:
        asyncio.set_event_loop(loop)
        loop.run_until_complete(start())
        ready.set()
        loop.run_forever()

    thread = threading.Thread(target=run, name=f'bench-{name}-{mode}', daemon=True)
    thread.start()

    if not ready.wait(10):
        raise RuntimeError(f'Benchmark target {name} did not start in time')

    try:
        yield served
    finally:
        asyncio.run_coroutine_threadsafe(state['runner'].cleanup(), loop).result(10)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(10)
