"""
Report guidance never reaches the report, and evidence shows the request
and the response themselves.
"""

from fastapi.testclient import TestClient

from app.core.reports import DocSection, EvidenceData, ReportDocument, render_html, render_markdown
from app.core.reports.document import without_exchanges
from app.core.reports.markdown_finding import exchanges
from app.models import FlowSource, ProxyFlow, ReportSection
from app.services.reports.exchanges import BODY_LIMIT, cut, exchange_text
from tests.reports_support import call, create_report, engagement, get_report, report_url, sections_of


OLD_REMEDIATION = (
    'Recommend the fix at its root (validation, encoding, an authorization check on the server) rather than a filter for the exact payload used. '
    'Mention any defence in depth that would have limited the impact.\n'
)


def flow(**fields: object) -> ProxyFlow:
    """
    A captured exchange, not stored.
    """

    values = {
        'method':           'POST',
        'scheme':           'https',
        'host':             'app.test',
        'port':             443,
        'path':             '/login',
        'query':            'next=/',
        'http_version':     'HTTP/1.1',
        'request_headers':  [['Host', 'app.test'], ['Cookie', 'session=abcdef123456']],
        'request_body':     b'user=a',
        'request_size':     6,
        'status_code':      200,
        'response_headers': [['Content-Type', 'application/json']],
        'response_body':    b'{"ok":true}',
        'response_size':    11,
        'source':           FlowSource.PROXY,
        **fields,
    }

    return ProxyFlow(**values)


def test_exchange_text_is_the_http_message() -> None:
    """
    Start line, headers and body of both sides; binary bodies are named,
    long ones cut without leaving half a word.
    """

    request, response = exchange_text(flow())

    assert request == 'POST /login?next=/ HTTP/1.1\nHost: app.test\nCookie: session=abcdef123456\n\nuser=a'
    assert response == 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"ok":true}'
    assert exchange_text(flow(status_code=None))[1] == ''
    assert exchange_text(flow(response_headers=[['Content-Type', 'image/png']], response_body=b'\x89PNG\xff', response_size=5))[1].endswith('[5 bytes of image/png]')
    assert cut('a b' + 'c' * BODY_LIMIT, BODY_LIMIT) == f'a\n[{BODY_LIMIT + 1:,} more characters]'


def test_steps_are_not_printed_twice() -> None:
    """
    A request identical to the steps is referred to, the response shown.
    """

    request, response = exchange_text(flow())
    text = exchanges([EvidenceData(1, method='POST', url='https://app.test/login', status_code=200, request=request, response=response)], request)

    assert 'as in the steps' in text and 'Cookie:' not in text and '```http\nHTTP/1.1 200 OK' in text
    assert 'request 1' not in text


def test_empty_sections_are_not_printed() -> None:
    """
    A section with nothing under its heading is left out of both formats.
    """

    document = ReportDocument('R', 'custom', 'draft', sections=[DocSection(1, 'summary', 'Written', 'Text.'), DocSection(2, 'impact', 'Unwritten', '')])

    assert 'Unwritten' not in render_markdown(document) and 'Unwritten' not in render_html(document) and 'Written' in render_html(document)


def test_a_new_report_prints_no_guidance_and_shows_its_evidence(client: TestClient, vault: dict) -> None:
    """
    Hints come beside the text; the preview holds the evidence exchange;
    an old section still holding the guidance reads as empty.
    """

    data = engagement(client, vault)
    report = create_report(client, vault['id'], template='bug_bounty', finding_ids=[data['high']['id']])
    url = report_url(vault['id'], report['id'])
    remediation = sections_of(report, 'remediation')[0]
    section = sections_of(report, 'finding')[0]

    assert remediation['body'] == '' and 'root' in remediation['hint']
    assert section['body'] == '' and section['hint'] and section['evidence_flow_ids']

    async def store() -> None:
        async with client.app.state.container.session_factory() as session:
            (await session.get(ReportSection, remediation['id'])).body = OLD_REMEDIATION
            await session.commit()

    client.portal.call(store)

    preview = call(client, 'GET', f'{url}/render?format=markdown')['content']

    assert sections_of(get_report(client, vault['id'], report['id']), 'remediation')[0]['body'] == ''
    assert 'Recommend the fix' not in preview and '\n## Remediation' not in preview
    assert '#### Evidence' in preview and '```http\n' in preview and 'HTTP/1.1' in preview


def test_evidence_can_be_listed_without_being_shown() -> None:
    """
    What an agent without the history permission gets.
    """

    item = EvidenceData(4, method='GET', url='https://a.test/', request='GET / HTTP/1.1', response='HTTP/1.1 200 OK')
    hidden = without_exchanges(ReportDocument('R', 'custom', 'draft', sections=[DocSection(1, 'finding', 'F', evidence=[item])]))

    assert hidden.sections[0].evidence[0].request == '' and hidden.sections[0].evidence[0].url == 'https://a.test/'
