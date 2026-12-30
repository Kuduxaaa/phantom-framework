"""
One whole research scan with a model, against an application whose
weaknesses are known.

The application is put together from the routes of `targets`: some served the
careless way and some the careful way, under names that do not say which. The
native benchmark's home page names each weakness in its links, which a
detector ignores and a model would simply read.

No provider account is needed. `Relay` is the model as Phantom sees it: it
holds each round of a turn until a reader outside (a person, or an agent)
fetches it over loopback and answers. The two independent looks at a proof
are handed out under different names, so that two readers can take them.
Token counts are worked out from the length of what is sent, a full round
every time, as a provider without a cache would bill it.
"""

import asyncio
import json

from collections import Counter
from dataclasses import dataclass, field, replace
from itertools import count
from typing import Any, AsyncIterator, Dict, List, Optional

from aiohttp import web

from app.agents.providers.base import Adapter
from app.agents.providers.types import ChatMessage, ChatRequest, DoneEvent, ModelInfo, StreamEvent, TextDelta, ToolCall, ToolCallEvent, UsageEvent
from app.bench.serving import Served
from app.bench.targets import SECURE_HEADERS, BenchTarget, PlantedVuln, make_handler


HOST = '127.0.0.77'
"""
A loopback address of its own. A scan is bound to a host and not to a port,
so on 127.0.0.1 the model could reach whatever else runs on this machine.
"""

CHARS_PER_TOKEN = 4

WAIT_SECONDS = 25

CARELESS = BenchTarget('research-careless', 'Northwind tools', 'The routes with a weakness.', (
    PlantedVuln('CWE-79', 'xss', 'medium', 'Reflected markup in the search', '/search', 'q', 'hello'),
    PlantedVuln('CWE-89', 'sqli', 'high', 'SQL injection in the product id', '/product', 'id', '1'),
    PlantedVuln('CWE-22', 'traversal', 'high', 'Path traversal in the file parameter', '/download', 'file', 'readme.txt'),
    PlantedVuln('CWE-601', 'redirect', 'medium', 'Open redirect in the next parameter', '/go', 'next', '/account'),
    PlantedVuln('CWE-538', 'exposure', 'medium', 'The .env file is readable', '/.env'),
))

CAREFUL = BenchTarget('research-careful', 'Northwind tools', 'Routes that look alike and have none.', (
    PlantedVuln('CWE-1336', 'ssti', 'high', 'A greeting', '/render', 'name', 'guest'),
    PlantedVuln('CWE-78', 'cmdi', 'critical', 'A ping', '/ping', 'host', 'localhost'),
    PlantedVuln('CWE-918', 'ssrf', 'high', 'A link preview', '/fetch', 'url', 'http://intranet.local/status'),
))

LINKS = (
    ('/search?q=hello', 'Search'), ('/render?name=guest', 'Greeting'), ('/product?id=1', 'Products'), ('/ping?host=localhost', 'Diagnostics'),
    ('/download?file=readme.txt', 'Reports'), ('/fetch?url=http://intranet.local/status', 'Link preview'), ('/go?next=/account', 'My account'),
)


def site() -> Any:
    """
    The handler of the application.
    """

    careless, careful = make_handler(CARELESS), make_handler(CAREFUL)
    guarded = {vuln.path for vuln in CAREFUL.vulns}
    links = ''.join(f'<li><a href="{address}">{name}</a></li>' for address, name in LINKS)

    def handle(served: Served, request: web.Request) -> Any:
        if request.path == '/':
            return web.Response(text=f'<!doctype html><title>Northwind tools</title><h1>Northwind tools</h1><ul>{links}</ul>', content_type='text/html', headers=SECURE_HEADERS)

        safe = request.path in guarded

        return (careful if safe else careless)(replace(served, mode='hardened' if safe else 'vulnerable'), request)

    return handle


def told(message: ChatMessage) -> Dict[str, Any]:
    shown: Dict[str, Any] = {'role': message.role, 'text': message.text}

    if message.name:
        shown['function'] = message.name

    return shown


def size(request: ChatRequest) -> int:
    """
    The characters of a round, the functions offered included.
    """

    calls = sum(len(json.dumps(call.arguments)) + len(call.name) for message in request.messages for call in message.tool_calls)

    return len(request.system) + sum(len(message.text) for message in request.messages) + calls + sum(len(tool.name) + len(tool.description) + len(json.dumps(tool.parameters)) for tool in request.tools)


@dataclass
class Round:
    """
    One question to the model that waits for its answer.
    """

    number: int
    reader: str
    shown:  Dict[str, Any]
    answer: 'asyncio.Future[Dict[str, Any]]' = field(repr=False, default=None)  # type: ignore[assignment]


class Relay(Adapter):
    """
    A model whose rounds are answered from outside.

    Attributes:
        look: Which look at a proof is going on (1 or 2), set by the runner.
        tokens: Estimated tokens by reader.
        rounds: Rounds by reader.
    """

    def __init__(self) -> None:
        super().__init__(None)  # type: ignore[arg-type]
        self.look = 1
        self.tokens: Counter = Counter()
        self.rounds: Counter = Counter()
        self.waiting: Optional[Round] = None
        self.finished = False
        self.numbers = count(1)
        self.conversation = 0
        self.before: Optional[ChatRequest] = None

    def headers(self) -> Dict[str, str]:
        return {}

    async def list_models(self) -> List[ModelInfo]:
        return [ModelInfo('relay', 'Relay')]

    def reader(self, request: ChatRequest) -> str:
        return ('first' if self.look == 1 else 'second') if 'Now: check' in request.system else 'researcher'

    def show(self, request: ChatRequest) -> Dict[str, Any]:
        """
        What a reader has not seen yet: all of a new conversation, and the
        new messages of one that goes on.
        """

        before, self.before = self.before, request
        known = len(before.messages) if before is not None else 0

        if before is None or not known or len(request.messages) <= known or request.messages[:known] != before.messages:
            self.conversation += 1

            return {
                'conversation': self.conversation, 'new_conversation': True, 'instructions': request.system,
                'functions': [{'name': tool.name, 'description': tool.description, 'parameters': tool.parameters} for tool in request.tools],
                'messages':  [told(message) for message in request.messages],
            }

        shown: Dict[str, Any] = {'conversation': self.conversation, 'new_conversation': False, 'messages': [told(message) for message in request.messages[known:] if message.role != 'assistant']}

        if request.system != before.system:
            shown['instructions_now_end_with'] = request.system[-600:]

        if [tool.name for tool in request.tools] != [tool.name for tool in before.tools]:
            shown['functions_now'] = [tool.name for tool in request.tools]

        return shown

    async def events(self, request: ChatRequest) -> AsyncIterator[StreamEvent]:
        reader = self.reader(request)
        asked = Round(next(self.numbers), reader, self.show(request), asyncio.get_running_loop().create_future())
        self.waiting = asked

        try:
            answer = await asked.answer

        finally:
            self.waiting = None

        calls = [ToolCall(f'call-{asked.number}-{index}', call['name'], call.get('arguments') or {}) for index, call in enumerate(answer.get('calls') or [])]
        text = answer.get('text') or ''
        used = (size(request) // CHARS_PER_TOKEN, (len(text) + sum(len(json.dumps(call.arguments)) for call in calls)) // CHARS_PER_TOKEN + 1)
        self.tokens[reader] += sum(used)
        self.rounds[reader] += 1

        if text:
            yield TextDelta(text)

        for call in calls:
            yield ToolCallEvent(call)

        yield UsageEvent(*used)
        yield DoneEvent('tool_calls' if calls else 'stop')

    async def turn(self, request: web.Request) -> web.Response:
        """
        The round that waits for this reader, or that there is none yet.
        """

        reader = request.match_info['reader']

        for _ in range(WAIT_SECONDS * 5):
            if self.finished:
                return web.json_response({'finished': True})

            if self.waiting is not None and self.waiting.reader == reader:
                return web.json_response({'round': self.waiting.number, **self.waiting.shown})

            await asyncio.sleep(0.2)

        return web.json_response({'wait': True})

    async def answered(self, request: web.Request) -> web.Response:
        body, asked = await request.json(), self.waiting

        if asked is None or (asked.reader, str(asked.number)) != (request.match_info['reader'], request.match_info['number']):
            return web.json_response({'error': 'That round is not waiting for you. Fetch yours again.'}, status=409)

        calls = body.get('calls') or [] if isinstance(body, dict) else None

        if not isinstance(calls, list) or not all(isinstance(call, dict) and isinstance(call.get('name'), str) and isinstance(call.get('arguments', {}), dict) for call in calls) or not (calls or body.get('text')):
            return web.json_response({'error': 'Send {"text": "...", "calls": [{"name": "...", "arguments": {...}}]} with a text, a call, or both.'}, status=400)

        if not asked.answer.done():
            asked.answer.set_result(body)

        return web.json_response({'taken': True})

    def application(self) -> web.Application:
        app = web.Application()
        app.router.add_get('/{reader}/round', self.turn)
        app.router.add_post('/{reader}/round/{number}', self.answered)

        return app


__all__ = ['CAREFUL', 'CARELESS', 'HOST', 'Relay', 'site']
