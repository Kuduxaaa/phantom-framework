"""
Intruder templates: § markers and escaping, byte spans and rendering,
position suggestions, and rendered bytes parsed into the request that is
sent (destination, Host header, Content-Length).
"""

import pytest

from app.core.intruder import Endpoint, RequestError, TemplateError, build_request, char_spans, escape, mark, parse_request, parse_template, render, suggest


def test_markers_name_positions_in_order_with_base_values() -> None:
    """
    The marked text is the base value; `§§` is an empty insertion point;
    names follow the order.
    """

    template = parse_template('GET /a?x=§1§&y=§§ HTTP/1.1\nHost: §h§\n\n')

    assert template.text == 'GET /a?x=1&y= HTTP/1.1\nHost: h\n\n'
    assert [(item.name, item.base) for item in template.positions] == [('1', '1'), ('2', ''), ('3', 'h')]
    assert [(item.start, item.end) for item in template.positions] == [(9, 10), (13, 13), (29, 30)]


def test_escapes_keep_literal_markers_and_backslashes() -> None:
    """
    `\\§` is a literal §, `\\\\§` a backslash then a marker; backslashes
    elsewhere are literal.
    """

    template = parse_template('a\\§b \\\\§c§ d\\e')

    assert template.text == 'a§b \\c d\\e'
    assert [item.base for item in template.positions] == ['c']


def test_mark_and_escape_round_trip() -> None:
    """
    `mark` writes a template that parses back to the same text and spans,
    whatever § and backslashes the text holds.
    """

    text = 'POST /§x\\ HTTP/1.1\r\nCookie: a=é\\\r\n\r\n{"k": "v§\\"}'
    spans = [(6, 8), (31, 33), (44, 47)]
    template = parse_template(mark(text, spans))

    assert template.text == text
    assert char_spans(template) == spans
    assert parse_template(escape(text)).text == text and parse_template(escape(text)).positions == ()


def test_spans_are_utf8_bytes_and_render_substitutes() -> None:
    """
    Spans count bytes, so multi-byte text before a position is handled;
    positions without a payload keep their base value.
    """

    template = parse_template('é=§1§&ü=§2§')

    assert [(item.start, item.end) for item in template.positions] == [(3, 4), (8, 9)]
    assert render(template, {'2': 'ZZ'}) == 'é=1&ü=ZZ'.encode('utf-8')
    assert render(template, {'1': '§', '2': ''}) == 'é=§&ü='.encode('utf-8')


def test_unclosed_marker_and_too_many_positions_are_refused() -> None:
    """
    An odd number of markers or more than 32 positions fail with the offset.
    """

    with pytest.raises(TemplateError) as error:
        parse_template('GET /§a HTTP/1.1')

    assert error.value.offset == 5

    with pytest.raises(TemplateError):
        parse_template('§§' * 33)


def test_suggestions_cover_query_form_json_and_cookies() -> None:
    """
    Auto-mark suggests query values (empty ones too), cookie values, and
    JSON scalars without their quotes.
    """

    text = (
        'POST /p?q=1&r= HTTP/1.1\nHost: a\nCookie: sid=abc; t=2\nContent-Type: application/json\n\n'
        '{"a": "x", "b": [1, true, null], "c": {"d": "e\\"f"}}'
    )

    found = [(item.kind, item.key, text[item.start:item.end]) for item in suggest(text)]

    assert found == [
        ('query', 'q', '1'), ('query', 'r', ''), ('cookie', 'sid', 'abc'), ('cookie', 't', '2'),
        ('json', 'a', 'x'), ('json', 'b', '1'), ('json', 'b', 'true'), ('json', 'b', 'null'), ('json', 'd', 'e\\"f'),
    ]


def test_path_segments_that_look_like_ids_are_suggested() -> None:
    """
    Auto-mark suggests id-looking path segments (numbers, UUIDs, long hex
    and mixed tokens), keyed by the segment before them, and leaves
    versions and ordinary words alone.
    """

    from app.core.intruder.autopos import looks_like_id

    text = 'GET /api/v1/users/4815/orders/ffffffffffffffffffffffff?q=1 HTTP/1.1\nHost: a\n\n'
    found = [(item.kind, item.key, text[item.start:item.end]) for item in suggest(text)]

    assert ('path', 'users', '4815') in found
    assert ('path', 'orders', 'ffffffffffffffffffffffff') in found
    assert ('query', 'q', '1') in found
    assert [value for kind, _key, value in found if kind == 'path'] == ['4815', 'ffffffffffffffffffffffff']
    assert all(looks_like_id(value) for value in ('123', '00000000-0000-0000-0000-000000000000', 'a1b2c3d4e5f6a7b8', 'aB3xY7qP0mN2kL9w'))
    assert not any(looks_like_id(value) for value in ('v1', 'users', 'search', 'report', '', 'v2024'))


def test_form_bodies_are_suggested_and_other_bodies_are_not() -> None:
    """
    Form fields are suggested; an unparseable JSON or a plain text body
    gives no body suggestions.
    """

    form = 'POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=bob&pass=x'
    broken = 'POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{"a": '
    plain = 'POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nhello=world'

    assert [form[item.start:item.end] for item in suggest(form)] == ['bob', 'x']
    assert suggest(broken) == [] and suggest(plain) == []
    assert parse_template(mark(form, [(item.start, item.end) for item in suggest(form)])).positions[1].base == 'x'


def test_requests_parse_with_crlf_or_lf_and_go_to_the_endpoint() -> None:
    """
    The endpoint is the destination; Content-Length is replaced with the
    real length; the Host header host is extracted for the scope check.
    """

    endpoint = Endpoint('https', 'shop.test', 8443)
    raw = parse_request(b'POST /cart?id=1 HTTP/1.1\nHost: Shop.test:8443\nContent-Length: 999\n\nab\r\ncd')
    request = build_request(raw, endpoint)

    assert (raw.method, raw.target, raw.version) == ('POST', '/cart?id=1', 'HTTP/1.1')
    assert request.url == 'https://shop.test:8443/cart?id=1'
    assert request.headers == [('Host', 'Shop.test:8443'), ('Content-Length', '6')]
    assert request.body == b'ab\r\ncd' and request.host == 'shop.test' and request.host_header == 'shop.test'


def test_absolute_targets_and_unchanged_lengths() -> None:
    """
    An absolute-form target names the destination; with the option off,
    Content-Length is sent as written.
    """

    endpoint = Endpoint('http', '127.0.0.1', 80)
    absolute = build_request(parse_request(b'GET http://Evil.test:81/x HTTP/1.1\r\n\r\n'), endpoint)
    kept = build_request(parse_request(b'POST / HTTP/1.1\r\nContent-Length: 1\r\n\r\nabc'), endpoint, update_length=False)
    empty = build_request(parse_request(b'POST / HTTP/1.1\r\n\r\n'), endpoint)

    assert absolute.url == 'http://Evil.test:81/x' and absolute.host == 'evil.test' and absolute.host_header is None
    assert kept.headers == [('Content-Length', '1')] and kept.body == b'abc'
    assert empty.headers == [('Content-Length', '0')]


@pytest.mark.parametrize('data', [b'', b'GET\r\n\r\n', b'G\x00T / HTTP/1.1\r\n\r\n', b'GET / HTTP/1.1\r\nBad Header\r\n\r\n', b'GET / HTTP/1.1\r\n Name: x\r\n\r\n'])
def test_malformed_requests_are_refused(data: bytes) -> None:
    """
    A request line without a target, a bad method or a header line without
    a name is refused.
    """

    with pytest.raises(RequestError):
        parse_request(data)


def test_host_header_that_names_no_host_is_kept_for_refusal() -> None:
    """
    A Host header that names no host is kept as written, so the scope
    check refuses it instead of ignoring it.
    """

    request = build_request(parse_request(b'GET / HTTP/1.1\r\nHost: [bad\r\n\r\n'), Endpoint('http', 'a.test', 80))

    assert request.host_header == '[bad'
