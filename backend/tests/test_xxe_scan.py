"""
The scanner's own XXE check: it resends a captured XML request with a
document type that declares an internal entity holding a marker, and reports
it only when the answer carries the expanded marker. A parser that leaves
the reference unexpanded, or a body with no text node to carry it, is not
reported.
"""

import asyncio
import re

from app.core.scanners.script_reader import xml_calls
from app.core.scanners.xxe import craft, token, verdict
from app.engines.base import FindingReport, ScanContext
from app.engines.xxe import XxeEngine


BODY = '<?xml version="1.0"?><reset><login>bee</login><secret>x</secret></reset>'


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def test_craft_declares_an_entity_and_references_it() -> None:
    marker, entity = token()
    probe = craft(BODY, marker, entity)

    # The declaration holds only the head of the marker; the tail follows the
    # reference, so the whole marker forms only when the entity is resolved.
    assert f'<!ENTITY {entity} "{marker[:len(marker) // 2]}">' in probe
    assert marker not in probe
    assert f'&{entity};' in probe and '<login>bee</login>' not in probe


def test_a_body_with_no_text_node_cannot_be_crafted() -> None:
    marker, entity = token()

    assert craft('<ping/>', marker, entity) is None


def test_an_expanded_marker_is_a_finding() -> None:
    assert verdict(answer('<reset>...</reset>'), answer('<reset>PXMARK...</reset>'), 'PXMARK') == 'PXMARK'


def test_an_unexpanded_reference_is_not_a_finding() -> None:
    marker, entity = token()

    assert verdict(answer(BODY), answer(f'<reset><login>&{entity};</login></reset>'), marker) is None


XHR_SCRIPT = '''
function reset() {
  var xmlHttp = new XMLHttpRequest();
  xmlHttp.open("POST", "xxe-2.php", true);
  xmlHttp.setRequestHeader("Content-Type", "text/xml");
  xmlHttp.send("<reset><login>" + login + "</login><secret>" + secret + "</secret></reset>");
}
'''

FETCH_SCRIPT = '''
fetch("/api/import", { method: "POST", headers: {"Content-Type": "application/xml"},
  body: "<order><sku>" + sku + "</sku></order>" });
'''


def test_xml_calls_reads_an_xhr_open_and_send() -> None:
    points = xml_calls(XHR_SCRIPT, 'http://bwapp.test/xxe-1.php')

    assert points == [{'method': 'POST', 'path': '/xxe-2.php', 'body': '<reset><login>x</login><secret>x</secret></reset>'}]


def test_xml_calls_reads_a_fetch_body() -> None:
    points = xml_calls(FETCH_SCRIPT, 'http://shop.test/cart')

    assert points == [{'method': 'POST', 'path': '/api/import', 'body': '<order><sku>x</sku></order>'}]


def test_xml_calls_ignores_a_non_xml_body() -> None:
    assert xml_calls('xhr.open("POST","/save"); xhr.send("name=" + value);', 'http://x.test/p') == []


class EntityLab:
    """An XML parser that resolves declared internal entities."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        entities = dict(re.findall(r'<!ENTITY\s+(\w+)\s+"([^"]*)"', body or ''))
        doc = re.sub(r'<!DOCTYPE[^>]*\[[^\]]*\]>', '', body or '')

        for name, value in entities.items():
            doc = doc.replace(f'&{name};', value)

        return answer(f'<html>{doc}</html>')


class SafeLab:
    """A parser with entity processing off: the reference is left as written."""

    async def request(self, method: str, url: str, headers=None, body=None, follow=None, **_) -> dict:
        return answer(f'<html>{body}</html>')


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        inputs={'xml_points': [{'method': 'POST', 'path': '/xxe', 'body': BODY}]},
    )

    state = asyncio.run(XxeEngine().run(context))

    return [state, found]


def test_the_engine_finds_xxe_end_to_end() -> None:
    state, found = _run(EntityLab())

    assert state == {'checked': 1, 'inband': 1, 'oob': 0}
    assert [(r.cwe_id, r.severity) for r in found] == [('CWE-611', 'high')]


def test_the_engine_is_silent_when_entities_are_off() -> None:
    state, found = _run(SafeLab())

    assert state == {'checked': 1, 'inband': 0, 'oob': 0}
    assert found == []
