#!/usr/bin/env python3
"""
Phantom in a pipeline (`docs/guides/ci.md`): send scanner results and
fail the build when the findings break the policy. One file, Python 3.9
or newer, nothing to install.

    python phantom_ci.py results.sarif --target app.example.com --save --fail-on high
    python phantom_ci.py --source . --target app.example.com --new-only --fail-on high

The first records the results and judges everything that is open. The
second suits a pull request: it records nothing and fails only on what
Phantom does not know yet. The address comes from PHANTOM and the token from PHANTOM_TOKEN, so the
token never appears in a command line. Exit code 0 passes, 1 is a broken
policy, 2 is a check that could not run.
"""

import argparse
import io
import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

from pathlib import Path
from typing import Any, Dict, List, Optional


PASSED, FAILED, BROKEN = 0, 1, 2

SHOWN = 20

FORMATS = {'.sarif': 'sarif', '.csv': 'csv', '.json': 'json', '.lock': 'dependencies'}

LOCKS = ('package-lock.json', 'npm-shrinkwrap.json', 'requirements.txt')

SEVERITIES = ('critical', 'high', 'medium', 'low')

MAX_ARCHIVE = 30 * 1_048_576

LEFT_OUT = {'node_modules', '.git', 'vendor', 'dist', 'build', '.venv', 'venv', '__pycache__', 'bower_components', 'target'}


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

    def ask(self, path: str, body: Optional[Dict[str, Any]] = None, archive: Optional[bytes] = None) -> Any:
        """
        The JSON answer of one request, which can carry a JSON body or an
        archive.

        Raises:
            CannotRun: No answer, a refusal, or no JSON.
        """

        headers = {'Accept': 'application/json', **({'Authorization': f'Bearer {self.token}'} if self.token else {})}
        data = None

        if body is not None:
            headers['Content-Type'] = 'application/json'
            data = json.dumps(body).encode('utf-8')
        elif archive is not None:
            edge = uuid.uuid4().hex
            headers['Content-Type'] = f'multipart/form-data; boundary={edge}'
            data = f'--{edge}\r\nContent-Disposition: form-data; name="file"; filename="source.zip"\r\nContent-Type: application/zip\r\n\r\n'.encode('ascii') + archive + f'\r\n--{edge}--\r\n'.encode('ascii')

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


def target_of(phantom: Phantom, name: str) -> int:
    found = next((item['id'] for item in phantom.ask('/targets') if item['identifier'].lower() == name.lower()), None)

    if found is None:
        raise CannotRun(f'Phantom has no target {name}')

    return found


def tell(name: str, result: Dict[str, Any], save: bool) -> Dict[str, Any]:
    fresh = result['valid'] - result['existing']

    print(f'{line(name)}: {fresh} new, {result["existing"]} known, {result["error_count"]} skipped' + ('' if save else ' (preview, nothing saved)'))

    for note in result.get('notes', []):
        print(f'  {line(note)}')

    for item in result['errors'][:SHOWN]:
        print(f'  skipped row {item["row"]}: {line(item["reason"])}')

    return result


def code_files(folder: Path) -> List[Path]:
    """
    The files of a project: those Git tracks, or all but installed and
    built ones where there is no Git. Links are not followed.
    """

    try:
        listed = subprocess.run(['git', '-C', str(folder), 'ls-files', '-z'], capture_output=True, check=True).stdout
        found = [folder / os.fsdecode(name) for name in listed.split(b'\0') if name]
    except (OSError, subprocess.CalledProcessError):
        found = []

    if not found:
        for place, folders, names in os.walk(folder):
            folders[:] = [name for name in folders if name not in LEFT_OUT]
            found.extend(Path(place) / name for name in names)

    return sorted(item for item in found if item.is_file() and not item.is_symlink() and not LEFT_OUT & set(item.relative_to(folder).parts[:-1]))


def send_code(phantom: Phantom, folder: Path, target: Optional[str], save: bool) -> Dict[str, Any]:
    if not target:
        raise CannotRun('--source needs --target, the target the code belongs to')

    if not folder.is_dir():
        raise CannotRun(f'{folder} is not a folder')

    files = code_files(folder)

    if not files:
        raise CannotRun(f'No files to check in {folder}')

    data = io.BytesIO()

    try:
        with zipfile.ZipFile(data, 'w', zipfile.ZIP_DEFLATED, strict_timestamps=False) as made:
            for item in files:
                made.write(item, item.relative_to(folder).as_posix())

                if data.tell() > MAX_ARCHIVE:
                    raise CannotRun('the code is larger than 30 MiB as a zip; name a smaller folder with --source')
    except OSError as error:
        raise CannotRun(f'Could not read {folder}: {error}') from error

    query = urllib.parse.urlencode({'target_id': target_of(phantom, target), 'dry_run': str(not save).lower()})

    return tell('source code', phantom.ask(f'/findings/source?{query}', archive=data.getvalue()), save)


def send(phantom: Phantom, file: Path, format: Optional[str], target: Optional[str], save: bool) -> Dict[str, Any]:
    kind = format or ('dependencies' if file.name.lower() in LOCKS else None) or FORMATS.get(file.suffix.lower())

    if kind is None:
        raise CannotRun(f'Name the format of {file.name} with --format')

    try:
        content = file.read_text(encoding='utf-8-sig')
    except (OSError, UnicodeDecodeError) as error:
        raise CannotRun(f'Could not read {file}: {error}') from error

    target_id = target_of(phantom, target) if target else None

    return tell(file.name, phantom.ask('/findings/import', {'format': kind, 'content': content, 'target_id': target_id, 'dry_run': not save}), save)


def judge_new(results: List[Dict[str, Any]], fail_on: str) -> int:
    """
    Judge only what these results add to what Phantom knows.
    """

    if any('fresh_by_severity' not in result for result in results):
        raise CannotRun('this Phantom is too old for --new-only')

    counted = SEVERITIES[:SEVERITIES.index(fail_on) + 1]
    total = sum(result['fresh_by_severity'].get(name, 0) for result in results for name in counted)

    if not total:
        print(f'Phantom gate passed: nothing new at {fail_on} or above')

        return PASSED

    print(f'Phantom gate failed: {total} new finding(s) at {fail_on} or above')

    listed = [item for result in results for item in result['fresh'] if item['severity'] in counted][:SHOWN]

    for item in listed:
        print(f'  [{item["severity"]}] {line(item["title"])}' + (' (was resolved, is back)' if item['returned'] else ''))

    if total > len(listed):
        print(f'  and {total - len(listed)} more')

    return FAILED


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
    parser.add_argument('--source', type=Path, metavar='FOLDER', help='also check the code of this folder; it is sent to your Phantom')
    parser.add_argument('--format', choices=('sarif', 'nuclei', 'zap', 'json', 'csv', 'dependencies'), help='read from the file name when left out')
    parser.add_argument('--target', help='target for results that name none, such as source code results')
    parser.add_argument('--save', action='store_true', help='record the results; without it they are only previewed')
    parser.add_argument('--fail-on', choices=SEVERITIES, help='fail on open findings at this severity or above')
    parser.add_argument('--new-only', action='store_true', help='judge only what these results add to what Phantom knows; needs --fail-on and saves nothing')
    parser.add_argument('--fail-on-overdue', action='store_true', help='fail on findings past their remediation date')
    parser.add_argument('--fail-on-exploited', action='store_true', help='fail on open findings whose CVE is known to be exploited')
    parser.add_argument('--timeout', type=float, default=60.0, help='seconds to wait for an answer')
    options = parser.parse_args(arguments)

    if options.new_only and (options.save or options.fail_on_overdue or options.fail_on_exploited or not options.fail_on or not (options.files or options.source)):
        parser.error('--new-only needs --fail-on and results or --source, and does not go with --save, --fail-on-overdue or --fail-on-exploited')

    try:
        phantom = Phantom(os.environ.get('PHANTOM', 'http://127.0.0.1:8000'), os.environ.get('PHANTOM_TOKEN'), options.timeout)

        results = [send(phantom, file, options.format, options.target, options.save) for file in options.files]

        if options.source:
            results.append(send_code(phantom, options.source, options.target, options.save))

        if options.new_only:
            return judge_new(results, options.fail_on)

        return judge(phantom, options.fail_on, options.fail_on_overdue, options.fail_on_exploited)
    except CannotRun as error:
        print(f'Phantom check could not run: {error}', file=sys.stderr)
    except (KeyError, TypeError) as error:
        print(f'Phantom check could not run: unexpected answer ({error.__class__.__name__})', file=sys.stderr)

    return BROKEN


if __name__ == '__main__':
    sys.exit(main())
