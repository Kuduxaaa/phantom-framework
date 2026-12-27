"""
The benchmark targets are what they claim to be: every planted weakness is
genuinely present in the vulnerable mode and genuinely absent from the hardened
twin, checked by hitting the routes directly, with no Phantom detector in the
loop. This keeps the ground truth honest — a target can never pass the suite by
being too weak to exhibit the weakness it declares.
"""

import asyncio

from typing import Dict, Tuple

import aiohttp
import pytest

from app.bench.serving import serving
from app.bench.targets import TARGETS, make_handler


async def fetch(session: aiohttp.ClientSession, base: str, path: str, params: Dict[str, str]) -> Tuple[int, Dict[str, str], str]:
    async with session.get(base + path, params=params, allow_redirects=False) as response:
        headers = {key.lower(): value for key, value in response.headers.items()}

        return response.status, headers, await response.text()


async def post_xml(session: aiohttp.ClientSession, base: str, path: str, body: str) -> str:
    async with session.post(base + path, data=body.encode(), headers={'Content-Type': 'application/xml'}, allow_redirects=False) as response:
        return await response.text()


# An XML document with an internal entity whose head sits in the declaration
# and whose tail sits by the reference, so the whole marker forms only where a
# parser resolves the entity — the same split the XXE detector relies on.
XXE_PROBE = '<?xml version="1.0"?><!DOCTYPE order [<!ENTITY bx "HEADMARK">]><order><item>&bx;TAILMARK</item></order>'
XXE_MARKER = 'HEADMARKTAILMARK'


# For each weakness kind: the request that triggers it and a check that reads
# `(status, headers, body)` and says whether the weakness is exhibited.
REDIRECTS = {301, 302, 303, 307, 308}

PROBES = {
    'xss':       (lambda p: (p, {'q_': '<script>bench</script>'}), lambda s, h, b: '<script>bench</script>' in b),
    'sqli':      (lambda p: (p, {'q_': "bench'"}),                 lambda s, h, b: s == 500 and 'SQL syntax' in b),
    'traversal': (lambda p: (p, {'q_': '../../../../etc/passwd'}), lambda s, h, b: 'root:x:0:0' in b),
    'redirect':  (lambda p: (p, {'q_': 'https://evil.example/'}),  lambda s, h, b: s in REDIRECTS and h.get('location') == 'https://evil.example/'),
    'ssti':      (lambda p: (p, {'q_': '{{1337*1331}}'}),          lambda s, h, b: '1779547' in b and '1337*1331' not in b),
    'cmdi':      (lambda p: (p, {'q_': '; echo phAAAA$()BBBBcmd'}), lambda s, h, b: 'phAAAABBBBcmd' in b),
    'ssrf':      (lambda p: (p, {'q_': 'http://169.254.169.254/latest/meta-data/'}), lambda s, h, b: 'ami-id' in b),
    'exposure':  (lambda p: (p, {}),                                lambda s, h, b: s == 200 and ('APP_KEY' in b or 'repositoryformatversion' in b)),
    'xpath':     (lambda p: (p, {'q_': "rock'"}),                   lambda s, h, b: 'xmlXPathEval' in b),
    'phpi':      (lambda p: (p, {'q_': 'print(31337*1337);'}),      lambda s, h, b: '41897569' in b),
}

HEADER_CHECKS = {
    'CWE-1021': lambda s, h, b: 'x-frame-options' not in h,
    'CWE-1004': lambda s, h, b: 'httponly' not in (h.get('set-cookie') or '').lower(),
    'CWE-693':  lambda s, h, b: 'content-security-policy' not in h,
}


def request_for(vuln):
    if vuln.kind == 'headers':
        return vuln.path, {}

    build, _check = PROBES[vuln.kind]
    path, params = build(vuln.path)

    return path, ({vuln.parameter: list(params.values())[0]} if params else {})


def check_for(vuln):
    if vuln.kind == 'headers':
        return HEADER_CHECKS[vuln.cwe]

    return PROBES[vuln.kind][1]


@pytest.mark.parametrize('target', TARGETS, ids=[target.name for target in TARGETS])
def test_target_exhibits_its_ground_truth(target):
    async def go():
        async with aiohttp.ClientSession() as session:
            with serving(target.name, 'vulnerable', make_handler(target)) as vulnerable, serving(target.name, 'hardened', make_handler(target)) as hardened:
                for vuln in target.vulns:
                    if vuln.kind == 'xxe':
                        exhibited = XXE_MARKER in await post_xml(session, vulnerable.url, vuln.path, XXE_PROBE)
                        clean = XXE_MARKER in await post_xml(session, hardened.url, vuln.path, XXE_PROBE)
                    else:
                        path, params = request_for(vuln)
                        check = check_for(vuln)

                        exhibited = check(*await fetch(session, vulnerable.url, path, params))
                        clean = check(*await fetch(session, hardened.url, path, params))

                    assert exhibited, f'{target.name}: vulnerable mode does not exhibit {vuln.cwe} at {vuln.path} ({vuln.title})'
                    assert not clean, f'{target.name}: hardened mode still exhibits {vuln.cwe} at {vuln.path} ({vuln.title})'

    asyncio.run(go())


def test_the_suite_covers_a_broad_set_of_weakness_classes():
    cwes = {vuln.cwe for target in TARGETS for vuln in target.vulns}

    # The active, high-value classes an autonomous web pentester must find.
    assert {'CWE-79', 'CWE-89', 'CWE-22', 'CWE-601', 'CWE-1336', 'CWE-78', 'CWE-918', 'CWE-643', 'CWE-94', 'CWE-611'} <= cwes
