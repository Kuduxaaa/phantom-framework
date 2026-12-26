#!/usr/bin/env python3
"""
Phantom in a pipeline (`docs/guides/ci.md`): send scanner results and
fail the build when the findings break the policy. One file, Python 3.9
or newer, nothing to install.

    python phantom_ci.py results.sarif --target app.example.com --save --fail-on high

The address comes from PHANTOM and the token from PHANTOM_TOKEN, so the
token never appears in a command line. Exit code 0 passes, 1 is a broken
policy, 2 is a check that could not run.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

from pathlib import Path
from typing import Any, Dict, List, Optional


PASSED, FAILED, BROKEN = 0, 1, 2

SHOWN = 20

FORMATS = {'.sarif': 'sarif', '.csv': 'csv', '.json': 'json', '.lock': 'dependencies'}

LOCKS = ('package-lock.json', 'npm-shrinkwrap.json', 'requirements.txt')

SEVERITIES = ('critical', 'high', 'medium', 'low')


class CannotRun(Exception):
    """
    The check could not be made; never taken for a pass.
    """


class Stay(urllib.request.HTTPRedirectHandler):
    """
    Refuses redirects, so the token is sent to the given address only.
    """

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class Phantom:
    def __init__(self, address: str, token: Optional[str], timeout: float):
        if urllib.parse.urlsplit(address).scheme not in ('http', 'https'):
            raise CannotRun('PHANTOM must be an http or https address')

        self.base = f'{address.rstrip("/")}/api/v1'
        self.token = token
        self.timeout = timeout
        self.opener = urllib.request.build_opener(Stay)

    def ask(self, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        """
        The JSON answer of one request.

        Raises:
            CannotRun: No answer, a refusal, or no JSON.
        """

        headers = {'Accept': 'application/json', **({'Authorization': f'Bearer {self.token}'} if self.token else {})}
        data = None

        if body is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(body).encode('utf-8')

        try:
            with self.opener.open(urllib.request.Request(self.base + path, data=data, headers=headers), timeout=self.timeout) as answer:
                return json.loads(answer.read())
        except urllib.error.HTTPError as error:
            raise CannotRun(f'Phantom answered {error.code}: {reason(error.read())}') from error
        except (OSError, ValueError) as error:
            raise CannotRun(f'Could not reach Phantom: {error}') from error


def reason(body: bytes) -> str:
    try:
        return str(json.loads(body)['error']['message'])
    except (ValueError, KeyError, TypeError):
        return 'no reason given'


def line(text: Any) -> str:
    """
    Text of a finding on one line, so it cannot pass for a command of the
    pipeline that prints it.
    """

    return ' '.join(str(text).split())[:200]


def send(phantom: Phantom, file: Path, format: Optional[str], target: Optional[str], save: bool) -> None:
    kind = format or ('dependencies' if file.name.lower() in LOCKS else None) or FORMATS.get(file.suffix.lower())

    if kind is None:
        raise CannotRun(f'Name the format of {file.name} with --format')

    try:
        content = file.read_text(encoding='utf-8-sig')
    except (OSError, UnicodeDecodeError) as error:
        raise CannotRun(f'Could not read {file}: {error}') from error

    target_id = None

    if target:
        target_id = next((item['id'] for item in phantom.ask('/targets') if item['identifier'].lower() == target.lower()), None)

        if target_id is None:
            raise CannotRun(f'Phantom has no target {target}')

    result = phantom.ask('/findings/import', {'format': kind, 'content': content, 'target_id': target_id, 'dry_run': not save})
    fresh = result['valid'] - result['existing']

    print(f'{line(file.name)}: {fresh} new, {result["existing"]} known, {result["error_count"]} skipped' + ('' if save else ' (preview, nothing saved)'))

    for item in result['errors'][:SHOWN]:
        print(f'  skipped row {item["row"]}: {line(item["reason"])}')


def judge(phantom: Phantom, fail_on: Optional[str], overdue: bool, exploited: bool) -> int:
    query = urllib.parse.urlencode({**({'fail_on': fail_on} if fail_on else {}), 'fail_on_overdue': str(overdue).lower(), 'fail_on_exploited': str(exploited).lower()})
    gate = phantom.ask(f'/findings/gate?{query}')

    if exploited and 'exploited' not in gate:
        raise CannotRun('this Phantom is too old for --fail-on-exploited')

    if gate['passed'] is True:
        print('Phantom gate passed')

        return PASSED

    print(f'Phantom gate failed: {"; ".join(map(line, gate["reasons"]))}')

    listed = {item['id']: item for item in [*gate['reopened'], *gate['blocking'], *gate.get('exploited', [])]}

    for item in list(listed.values())[:SHOWN]:
        print(f'  #{item["id"]} [{item["severity"]}] {line(item["title"])}')

    if len(listed) > SHOWN:
        print(f'  and {len(listed) - SHOWN} more')

    return FAILED


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog='phantom_ci', description='Send scanner results to Phantom and check whether the build may ship.')
    parser.add_argument('files', nargs='*', type=Path, help='SARIF, Nuclei, ZAP, JSON or CSV results, or a lock file')
    parser.add_argument('--format', choices=('sarif', 'nuclei', 'zap', 'json', 'csv', 'dependencies'), help='read from the file name when left out')
    parser.add_argument('--target', help='target for results that name none, such as source code results')
    parser.add_argument('--save', action='store_true', help='record the results; without it they are only previewed')
    parser.add_argument('--fail-on', choices=SEVERITIES, help='fail on open findings at this severity or above')
    parser.add_argument('--fail-on-overdue', action='store_true', help='fail on findings past their remediation date')
    parser.add_argument('--fail-on-exploited', action='store_true', help='fail on open findings whose CVE is known to be exploited')
    parser.add_argument('--timeout', type=float, default=60.0, help='seconds to wait for an answer')
    options = parser.parse_args(arguments)

    try:
        phantom = Phantom(os.environ.get('PHANTOM', 'http://127.0.0.1:8000'), os.environ.get('PHANTOM_TOKEN'), options.timeout)

        for file in options.files:
            send(phantom, file, options.format, options.target, options.save)

        return judge(phantom, options.fail_on, options.fail_on_overdue, options.fail_on_exploited)
    except CannotRun as error:
        print(f'Phantom check could not run: {error}', file=sys.stderr)
    except (KeyError, TypeError) as error:
        print(f'Phantom check could not run: unexpected answer ({error.__class__.__name__})', file=sys.stderr)

    return BROKEN


if __name__ == '__main__':
    sys.exit(main())
