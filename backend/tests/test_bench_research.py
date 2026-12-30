"""
The known application of a whole research run, and the relay that answers for
its model.
"""

import asyncio
import urllib.error
import urllib.request

from app.agents.providers.types import ChatMessage, ChatRequest, TextDelta, ToolCallEvent, UsageEvent
from app.bench.research_run import CAREFUL, CARELESS, HOST, Relay, site
from app.bench.serving import serving


def test_the_application_is_careless_only_where_it_says() -> None:
    def read(path: str) -> str:
        return urllib.request.urlopen(served.url + path, timeout=5).read().decode()

    with serving('research', 'mixed', site(), host=HOST) as served:
        home = read('/').lower()

        assert '<b>x</b>' in read('/search?q=%3Cb%3Ex%3C/b%3E')
        assert 'root:x:0' in read('/download?file=../../etc/passwd') and 'DB_PASSWORD' in read('/.env')
        assert '1781' not in read('/render?name=%7B%7B13*137%7D%7D') and 'instance-id' not in read('/fetch?url=http://169.254.169.254/latest/meta-data')
        assert not any(vuln.title.lower() in home for vuln in (*CARELESS.vulns, *CAREFUL.vulns)) and '.env' not in home


def test_a_round_waits_for_its_reader_and_shows_only_what_is_new() -> None:
    async def run() -> None:
        relay = Relay()
        opening = ChatRequest('relay', 'Now: check one claim', (ChatMessage('user', 'The claim'),))

        async def answer(reader: str, **said: object) -> dict:
            while relay.waiting is None:
                await asyncio.sleep(0)

            asked = relay.waiting
            assert asked.reader == reader
            asked.answer.set_result(said)

            return asked.shown

        async def ask(request: ChatRequest) -> list:
            return [event async for event in relay.events(request)]

        events, shown = await asyncio.gather(ask(opening), answer('first', calls=[{'name': 'test_send', 'arguments': {'url': 'x'}}]))

        assert [type(event) for event in events[:2]] == [ToolCallEvent, UsageEvent] and shown['new_conversation'] and shown['instructions'] == opening.system

        later = ChatRequest('relay', opening.system, (*opening.messages, ChatMessage('assistant', '', (events[0].call,)), ChatMessage('tool', 'It answered 200', name='test_send')))
        events, shown = await asyncio.gather(ask(later), answer('first', text='Done'))

        assert isinstance(events[0], TextDelta) and [message['text'] for message in shown['messages']] == ['It answered 200'] and not shown['new_conversation']

        relay.look = 2
        _, shown = await asyncio.gather(ask(opening), answer('second', text='Done'))

        assert shown['new_conversation'] and relay.rounds == {'first': 2, 'second': 1}

    asyncio.run(run())
