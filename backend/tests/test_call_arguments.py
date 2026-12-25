"""
What an approval card and the conversation show of a call's arguments:
always whole JSON, with credentials masked value by value and long values
shortened, never JSON cut in the middle.
"""

import json

from app.services.providers.turns.calls import SHOWN, shown


def test_a_masked_body_leaves_the_json_whole() -> None:
    text = shown({
        'method':  'POST',
        'url':     'http://127.0.0.1/login',
        'headers': [['Cookie', 'sid=abcdef123456'], ['Accept', '*/*']],
        'body':    'next=%2F&email=a%40b.test&password=hunter2hunter2',
    })
    data = json.loads(text)

    assert data['method'] == 'POST' and data['headers'][1] == ['Accept', '*/*']
    assert data['body'].startswith('next=%2F&email=a%40b.test&password=')
    assert 'hunter2' not in text and 'abcdef123456' not in text


def test_long_values_are_shortened_not_the_json() -> None:
    text = shown({'method': 'POST', 'url': 'http://127.0.0.1/x', 'body': 'a' * 5000, 'note': 'b' * 5000})
    data = json.loads(text)

    assert len(text) <= SHOWN
    assert data['url'] == 'http://127.0.0.1/x' and data['body'].endswith('…')


def test_a_token_inside_a_nested_value_is_masked() -> None:
    text = shown({'steps': [{'api_key': 'sk-abcdefghijklmnopqrstuvwxyz'}, {'raw': 'GET / HTTP/1.1\nAuthorization: Bearer topsecretvalue'}]})

    assert 'abcdefghijkl' not in text and 'topsecretvalue' not in text
