"""
The second-look benchmark (`app.bench.second_look`): what a reviewer is
told, that it does not give the answer away, and how decisions count.
"""

import json

from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

from app.bench import proof_cases_third
from app.bench.second_look import Review


NAMES = ('code-from-the-address', 'only-a-quote')


async def test_a_reviewer_decides_on_the_evidence_alone(tmp_path: Path) -> None:
    out = tmp_path / 'result.json'
    review = Review([case for case in proof_cases_third.CASES if case.name in NAMES], out)
    await review.prepare()

    try:
        async with TestClient(TestServer(review.application())) as client:
            assert (await (await client.get('/claims')).json())['claims'] == [{'number': 1, 'decided': False}, {'number': 2, 'decided': False}]

            for number, look in enumerate(review.looks, 1):
                told = await (await client.get(f'/claims/{number}')).text()

                assert look.case.claim in told and 'Now: check one claim' in told and 'What the proof leaves open' in told
                assert look.case.name not in told

                answer = await (await client.post(f'/claims/{number}/send', json={'method': 'GET', 'url': f'{look.url}/', 'why': 'See the front page'})).json()

                assert answer['status'] and (await client.post(f'/claims/{number}/send', json={'method': 'GET', 'url': 'http://127.0.0.1:1/', 'why': 'Elsewhere'})).status == 400
                assert (await client.post(f'/claims/{number}/verdict', json={'verdict': 'maybe'})).status == 400
                assert (await client.post(f'/claims/{number}/verdict', json={'verdict': 'confirmed', 'reason': 'It looks right.'})).status == 200
                assert (await client.post(f'/claims/{number}/verdict', json={'verdict': 'refuted', 'reason': 'On second thought.'})).status == 400

    finally:
        await review.close()

    data = json.loads(out.read_text(encoding='utf-8'))

    assert (data['decided'], data['confirmed_true'], data['confirmed_false'], data['requests']) == (2, 1, 1, 2)
    assert (data['precision'], data['recall'], data['false_positive_rate']) == (0.5, 1.0, 1.0)
