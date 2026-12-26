"""
Payload-driven requests go to the parameters the crawler found, not to the
template's generic guesses, so a scan of a known site sends far fewer
off-target requests. With nothing found the guesses stand.
"""

from app.core.scanners.injection import expand_injection_paths


def signature() -> dict:
    return {'requests': [
        {'method': 'GET', 'path': ['/?id={{payload}}', '/search?q={{payload}}', '/{{payload}}'], 'payloads': {'payload': ["'"]}},
        {'method': 'GET', 'path': ['/robots.txt']},
    ]}


def test_discovered_parameters_replace_the_guesses() -> None:
    found = expand_injection_paths(signature(), ['/item?ref={{payload}}', '/q?s={{payload}}'])

    assert found['requests'][0]['path'] == ['/{{payload}}', '/item?ref={{payload}}', '/q?s={{payload}}']
    assert found['requests'][1]['path'] == ['/robots.txt']


def test_the_guesses_stand_when_nothing_was_found() -> None:
    assert expand_injection_paths(signature(), [])['requests'][0]['path'] == ['/?id={{payload}}', '/search?q={{payload}}', '/{{payload}}']


def test_paths_are_tied_to_the_root_from_an_inner_page() -> None:
    found = expand_injection_paths(signature(), ['/item?ref={{payload}}'], 'http://shop.test/area/page')

    assert found['requests'][0]['path'] == ['/{{payload}}', '{{RootURL}}/item?ref={{payload}}']
