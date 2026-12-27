"""
The evidence excerpt shows the text a matcher recognised. Its regex is
matched per line, like the verdict matcher, so the proof does not run a
`.*` across line breaks and drag in far-apart content the matcher never
treated as one span.
"""

from app.core.scanners.signature_scanner import SignatureScanner


def test_the_excerpt_regex_does_not_span_across_the_body() -> None:
    scanner = SignatureScanner()
    body = '<title>A</title>\n' + 'X' * 120 + 'MARKER' + 'Y' * 200 + '\n<title>B</title>'
    matchers = [{'type': 'regex', 'regex': [r'<title>.*</title>'], 'part': 'body'}]
    excerpt = scanner._matched_text({'body': body, 'headers': {}, 'status_code': 200}, matchers)
    assert excerpt is not None
    assert 'MARKER' not in excerpt
    assert '<title>A</title>' in excerpt


def test_a_word_match_still_yields_its_excerpt() -> None:
    scanner = SignatureScanner()
    body = 'prefix ' + 'Z' * 50 + ' SQL syntax error near here ' + 'Z' * 50
    matchers = [{'type': 'word', 'words': ['SQL syntax error'], 'part': 'body'}]
    excerpt = scanner._matched_text({'body': body, 'headers': {}, 'status_code': 200}, matchers)
    assert excerpt is not None and 'SQL syntax error' in excerpt
