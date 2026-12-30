"""
Extractors pull values from a response to capture or to feed the next
request in a chain. These cover the edges where an extractor used to
capture the wrong span, miss a header, drop a value, or crash the batch.
"""

from app.core.signatures.executor import SignatureExecutor


def regex(config: dict, content: str):
    return SignatureExecutor._extract_regex(config, content)


def kval(config: dict, response: dict):
    return SignatureExecutor._extract_kval(config, response)


def test_a_regex_capture_does_not_cross_newlines() -> None:
    content = 'token=SECRET\nPASSWORD=should_not\nmore'
    assert regex({'regex': ['token=(.*)'], 'group': 1}, content) == ['SECRET']


def test_a_group_less_pattern_falls_back_to_the_whole_match() -> None:
    assert regex({'regex': ['[0-9]+']}, 'abc123def456') == ['123', '456']


def test_an_explicit_capture_group_is_honoured() -> None:
    assert regex({'regex': [r'id=(\d+)'], 'group': 1}, 'id=7') == ['7']


def test_a_non_integer_group_does_not_crash() -> None:
    assert regex({'regex': ['(a)'], 'group': None}, 'ab') == ['a']


def test_an_empty_captured_group_is_kept() -> None:
    assert regex({'regex': ['a(x*)b'], 'group': 1}, 'ab') == ['']


def test_kval_matches_a_header_by_underscore_or_dash() -> None:
    response = {'headers': {'Content-Type': 'text/html', 'Set-Cookie': 'a=b'}}
    assert kval({'kval': ['content_type']}, response) == ['text/html']
    assert kval({'kval': ['content-type']}, response) == ['text/html']
    assert kval({'kval': ['set_cookie']}, response) == ['a=b']
    assert kval({'kval': ['x_absent']}, response) == []


def xpath(content: str, *queries: str) -> list:
    return SignatureExecutor._extract_xpath({'xpath': list(queries)}, content)


def test_xpath_reads_xml_that_declares_its_encoding() -> None:
    """
    The parser refuses text with an encoding declaration, so every XML
    answer that has one used to give nothing.
    """

    for encoding in ('UTF-8', 'ISO-8859-1'):
        assert xpath(f'<?xml version="1.0" encoding="{encoding}"?><feed><title>café</title></feed>', '//title') == ['café']


def test_a_wrong_xpath_does_not_lose_the_others() -> None:
    page = '<html><title>Lab</title><a href="/x">x</a></html>'

    assert xpath(page, '//title[', '//title', '//a/@href') == ['Lab', '/x']
    assert xpath(page, 'count(//a)', 'string(//title)') == ['1', 'Lab']
    assert xpath('', '//title') == []
