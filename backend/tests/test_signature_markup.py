"""
The `markup` matcher: a payload counts where a browser runs it or makes an
element of it, and nowhere else.
"""

import html

from urllib.parse import unquote

import pytest

from app.core.signatures.markup import match_markup, reflections, script_code
from app.core.signatures.parser import SignatureParser
from app.core.signatures.validator import SignatureValidator
from app.mcp.tools.browser import ran
from app.models import Finding
from app.services.browser_drive import proof_addresses


HTML = {'Content-Type': 'text/html; charset=utf-8'}

POLYGLOT = "JavaScript://%250Aalert?.(1)//'/*\\'/*\\/*\"/*\\\"/*`/*\\`/*%26apos;)/*<!--></Title/</Style/</Script/</textArea/</iFrame/</noScript>\\74k<K/contentEditable/autoFocus/OnFocus=/*${/*/;{/**/(alert)(1)}//><Base/Href=//X55.is\\76-->"


def runs(body: str, needle: str = 'alert(1)', headers: dict = HTML) -> bool:
    return match_markup(headers, body, [needle], [])


@pytest.mark.parametrize('body', [
    '<p>Results for <svg/onload=alert(1)></p>',
    '<p><img src=x onerror=alert(1)></p>',
    '<input value="" autofocus onfocus=alert(1) x="">',
    '<title>Shop</title></script><svg/onload=alert(1)>',
    "<script>var q = ''-alert(1)-'';</script>",
    '<script>var q = "";alert(1)//";</script>',
    '<script>/* */alert(1);/* */</script>',
    '<script>var a = `x ${alert(1)} y`;</script>',
    '<a href="javascript:alert(1)">back</a>',
    '<a href=" java&#x0a;script:alert(1)">back</a>',
    '<button onclick="go(&#x27;&#x27;-alert(1)-&#x27;&#x27;)">Go</button>',
    '<script>var r = 4 / 2; var s = "a" / 2;alert(1)</script>',
])
def test_what_a_browser_runs(body: str) -> None:
    assert runs(body)


@pytest.mark.parametrize('body', [
    '<input type=hidden name=next value="&quot; autofocus onfocus=alert(1) x=&quot;">',
    "<a href=\"/?category=' autofocus onfocus=alert(1) x='\">clothing</a>",
    '<p>&lt;svg/onload=alert(1)&gt;</p>',
    '<textarea><svg/onload=alert(1)></textarea>',
    '<title><svg/onload=alert(1)></title>',
    '<!-- <svg/onload=alert(1)> -->',
    '<script>var q = "\\"-alert(1)-\\"";</script>',
    "<script>var q = \"'-alert(1)-'\";</script>",
    '<script>// alert(1)</script>',
    '<script>var r = /alert(1)/;</script>',
    '<script>var a = `alert(1)`;</script>',
    '<script type="application/json">{"q": alert(1)}</script>',
    '<img src="javascript:alert(1)">',
    '<a href="/go?to=javascript:alert(1)">go</a>',
    '<p>alert(1)</p>',
    '',
])
def test_what_does_nothing(body: str) -> None:
    assert not runs(body)


def test_the_answer_has_to_be_markup() -> None:
    body = '<svg/onload=alert(1)>'

    assert not runs(body, headers={'content-type': 'text/plain'})
    assert not runs(body, headers={'Content-Type': 'application/json'})
    assert runs(body, headers={'content-type': 'image/svg+xml'}) and runs(body, headers={})


def test_the_polyglot_counts_only_as_a_tag() -> None:
    assert runs(f'<p>{POLYGLOT}</p>', '(alert)(1)')
    assert not runs(f'<p>{html.escape(POLYGLOT)}</p>', '(alert)(1)')
    assert not runs(f'File not found: {POLYGLOT}', '(alert)(1)', {'Content-Type': 'text/plain'})


def test_an_empty_comment_hides_nothing() -> None:
    assert runs('<p><!--><img src=x onerror=alert(1)>--></p>')
    assert runs('<p><!---><img src=x onerror=alert(1)>--></p>')
    assert not runs('<p><!-- ><img src=x onerror=alert(1)>--></p>')


def test_tags_and_conditions() -> None:
    page = '<p>abc<xsshere>abc</p>'

    assert match_markup(HTML, page, [], ['xssHere'])
    assert not match_markup(HTML, '<p title="<xsshere>">x</p>', [], ['xsshere'])
    assert match_markup(HTML, page, ['alert(1)'], ['xsshere']) and not match_markup(HTML, page, ['alert(1)'], ['xsshere'], every=True)


def test_odd_scripts_end() -> None:
    for source in ("'unclosed", '`${`${', '/unclosed', '/*', '}}}}', '\\', '`\\', '[/]/'):
        assert len(script_code(source)) == len(source)


def test_the_type_is_part_of_the_signature_language() -> None:
    matcher = {'type': 'markup', 'script': 'alert(1)'}

    assert SignatureParser._parse_matchers([matcher])[0]['script'] == ['alert(1)']
    assert SignatureValidator._validate_matchers([matcher]) == []
    assert 'requires "script" or "tags"' in SignatureValidator._validate_matchers([{'type': 'markup'}])[0]


def test_what_became_of_each_value() -> None:
    url = 'http://shop.test/?a=%22%3E%3Cb%3E&b=%3Csvg/onload=alert(1)%3E&c=%3Ci%3E&d=%22x%22&e=plain&f=%3Cu%3E'
    page = '<a href="/?a=&quot;&gt;&lt;b&gt;">x</a><p><svg/onload=alert(1)></p><p><i></p><p>"x"</p>'
    became = {item['parameter']: item['result'] for item in reflections(url, None, HTML, page)}

    assert became == {'a': 'encoded', 'b': 'runs', 'c': 'markup', 'd': 'inert', 'f': 'absent'}
    assert reflections(url, None, {'Content-Type': 'text/plain'}, page)[1]['result'] == 'text'
    assert reflections('http://shop.test/', 'q=%27-alert(1)-%27', HTML, "<script>var a = ''-alert(1)-'';</script>")[0]['result'] == 'runs'
    assert reflections('http://shop.test/', 'q=%27-alert(1)-%27', HTML, '<script>var a = "\'-alert(1)-\'";</script>')[0]['result'] == 'inert'


def test_a_proof_uses_a_payload_that_opens_a_dialog() -> None:
    found = Finding(affected_url='http://shop.test/search', affected_parameter='q', cwe_id='CWE-79', evidence={'matches': [{'method': 'GET', 'url': 'http://shop.test/search?q=abc<xsshere>abc&page=2', 'payload': 'abc<xsshere>abc'}]})
    running = Finding(affected_url='http://shop.test/search', affected_parameter='q', cwe_id='CWE-79', evidence={'matches': [{'method': 'GET', 'url': 'http://shop.test/search?q=<svg/onload=alert(1)>', 'payload': '<svg/onload=alert(1)>'}]})
    bare = Finding(affected_url='http://shop.test/x')

    assert len(proof_addresses(found)) == 2 and all('alert(48213)' in unquote(url) for url in proof_addresses(found))
    assert 'alert(1)' in unquote(proof_addresses(running)[0]) and len(proof_addresses(running)) == 3
    assert proof_addresses(bare) == ['http://shop.test/x']


def test_silence_in_the_browser_is_not_proof() -> None:
    assert ran({'proof': '1'}).startswith('Yes')
    assert ran({}).startswith('Not shown') and ran({'dialogs': [{'message': 'Welcome'}]}).startswith('Not shown')
