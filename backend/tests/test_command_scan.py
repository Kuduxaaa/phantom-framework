"""
The scanner's own command-injection check: it sends each parameter a payload
that pauses the shell only if the value reaches an operating-system command,
and reads how long the answer takes. A delay that follows the pausing payload
but not a zero-delay control, and holds on a second request, is reported; a
uniformly slow site and a one-off slow answer are not.
"""

import asyncio

from app.core.scanners.command import PAYLOADS, plan
from app.engines.base import FindingReport, ScanContext
from app.engines.command import CommandEngine
from app.engines.registry import engine_registry


def answer(body: str, status: int = 200) -> dict:
    return {'status_code': status, 'body': body}


def _pauses(url: str, body) -> bool:
    """Whether a real pausing payload (not the zero-delay control) is present."""
    from urllib.parse import unquote_plus

    text = (unquote_plus(url) + ' ' + unquote_plus(body or '')).lower()

    return 'sleep 6' in text or 'ping -n 7' in text


class TimedLab:
    """
    `/ping?host=` runs the value in a shell command that reveals nothing in
    the body, but a genuine pausing payload holds the answer back while the
    zero-delay control and everything else returns at once. Only a delay can
    catch it.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        return {**answer('<pre>ok</pre>'), 'elapsed': 6.4 if _pauses(url, body) else 0.05}


class SlowSiteLab:
    """
    Every answer is slow, pausing payload or not, as a loaded or distant site
    would be. The control is just as slow as the payload, so there is no
    margin and nothing should be reported.
    """

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        return {**answer('<pre>ok</pre>'), 'elapsed': 6.6}


class OneSlowLab:
    """
    The very first pausing payload happens to be slow once, as a single
    jittery answer would be; every other answer, the re-sent payload
    included, is fast. The second look does not reproduce the delay, so it is
    not a finding.
    """

    def __init__(self) -> None:
        self.slow_seen = 0

    async def request(self, method: str, url: str, headers=None, body=None, **_) -> dict:
        if _pauses(url, body):
            self.slow_seen += 1

            if self.slow_seen == 1:
                return {**answer('<pre>ok</pre>'), 'elapsed': 6.5}

        return {**answer('<pre>ok</pre>'), 'elapsed': 0.05}


def _run(lab) -> list:
    found: list = []

    async def sink(report: FindingReport):
        found.append(report)

        return len(found)

    context = ScanContext(
        scan_id=1, base_url='http://lab.test/', config={'http': {'concurrency': 4}},
        http=lab, on_finding=sink,
        artifacts={'endpoints': ['/ping?host={{payload}}'], 'forms': []},
    )

    asyncio.run(CommandEngine().run(context))

    return found


def test_the_engine_is_registered_under_command() -> None:
    assert 'command' in {engine.name for engine in engine_registry.available()}


def test_the_plan_pairs_a_pause_with_a_zero_delay_control() -> None:
    items = plan(['/ping?host={{payload}}'], [], 'http://x.test/', {}, 60)

    assert len(items) == 1
    timing = items[0]['timing']

    assert len(timing) == len(PAYLOADS)
    assert all('slow' in pair and 'control' in pair for pair in timing)
    # The sleeping payload carries the real delay; its control does not.
    slow_urls = ' '.join(pair['slow']['url'] for pair in timing).lower()
    control_urls = ' '.join(pair['control']['url'] for pair in timing).lower()

    assert 'sleep' in slow_urls or 'ping' in slow_urls
    assert 'sleep+6' not in control_urls and 'n+7' not in control_urls


def test_a_time_delay_command_injection_is_a_finding() -> None:
    found = _run(TimedLab())

    assert [(r.affected_url, r.affected_parameter, r.cwe_id) for r in found] == [('http://lab.test/ping', 'host', 'CWE-78')]
    assert found[0].title == 'Command injection (time-based blind)'
    assert found[0].severity == 'critical'


def test_a_uniformly_slow_site_is_not_a_command_finding() -> None:
    assert _run(SlowSiteLab()) == []


def test_a_single_slow_answer_is_not_confirmed() -> None:
    assert _run(OneSlowLab()) == []
