"""
A scan that starts on an inner page tests the parameters found on the site
where they are, not under the page it started from.
"""

import asyncio

from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlsplit

import pytest

from app.core.scanners.injection import expand_injection_paths
from app.core.scanners.signature_scanner import SignatureScanner
from app.core.signatures.parser import SignatureParser


TEMPLATE = Path(__file__).parents[1] / 'templates' / 'injection' / 'xss' / 'js-context.yaml'


class ScriptLab:
    """
    Writes `cb` of `/legacy` into a script string without escaping it.
    """

    def __init__(self) -> None:
        self.sent: List[str] = []

    async def request(self, method: str, url: str, **_: Any) -> Dict[str, Any]:
        self.sent.append(url)
        parts = urlsplit(url)
        value = parse_qs(parts.query).get('cb', [''])[0] if parts.path == '/legacy' else ''
        body = f'<!doctype html><script>var cb="{value}";</script>'

        return {'url': url, 'status_code': 200, 'headers': {'Content-Type': 'text/html'}, 'body': body, 'raw': body}

    async def close(self) -> None:
        return None


@pytest.mark.parametrize('start', ['http://shop.test', 'http://shop.test/', 'http://shop.test/orders', 'http://shop.test/orders/open?page=2'])
def test_found_parameters_are_tested_where_they_are(start: str) -> None:
    signature = expand_injection_paths(SignatureParser.parse_yaml(TEMPLATE.read_text(encoding='utf-8')), ['/legacy?cb={{payload}}'], start)
    lab = ScriptLab()

    result = asyncio.run(SignatureScanner(http_client=lab).scan_with_signature(signature, start))

    assert {urlsplit(url).path for url in lab.sent if 'cb=' in url} == {'/legacy'}
    assert {urlsplit(item['url']).path for item in result['results']} == {'/legacy'}
