"""
The pipeline command: it previews or records results, fails the build
when the policy is broken, and never takes a failed check for a pass.
"""

import importlib.util
import json

from pathlib import Path

import pytest

from fastapi.testclient import TestClient

from tests.annotations_support import target


SPEC = importlib.util.spec_from_file_location('phantom_ci', Path(__file__).resolve().parents[2] / 'ci' / 'phantom_ci.py')

command = importlib.util.module_from_spec(SPEC)

SPEC.loader.exec_module(command)


@pytest.fixture
def results(client: TestClient, workspace: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """
    A results file, with the command wired to the test application.
    """

    def ask(_phantom, path: str, body=None, archive=None):
        if archive is not None:
            answer = client.post(f'/api/v1{path}', files={'file': ('source.zip', archive)})
        else:
            answer = client.post(f'/api/v1{path}', json=body) if body is not None else client.get(f'/api/v1{path}')

        if answer.status_code >= 400:
            raise command.CannotRun(command.reason(answer.content))

        return answer.json()

    monkeypatch.setattr(command.Phantom, 'ask', ask)
    target(client, '127.0.0.1')

    file = tmp_path / 'code.sarif'
    file.write_text(json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'Semgrep', 'rules': [{'id': 'sqli', 'shortDescription': {'text': 'Query\n::error::from input'}}]}}, 'results': [
        {'ruleId': 'sqli', 'level': 'error', 'message': {'text': 'Raw query'}, 'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'app.py'}, 'region': {'startLine': 4}}}]},
    ]}]}), encoding='utf-8')

    return file


def test_the_build_fails_only_once_the_results_are_saved(results: Path, capsys: pytest.CaptureFixture) -> None:
    arguments = [str(results), '--target', '127.0.0.1', '--fail-on', 'high']

    assert command.main(arguments) == command.PASSED
    assert '1 new, 0 known, 0 skipped (preview' in capsys.readouterr().out

    assert command.main([*arguments, '--save']) == command.FAILED
    printed = capsys.readouterr().out

    assert '1 open finding(s) at high or above' in printed
    assert not any(text.startswith('::') for text in printed.splitlines())
    assert command.main(['--fail-on', 'critical']) == command.PASSED


def test_a_pull_request_fails_only_on_what_it_adds(client: TestClient, results: Path, capsys: pytest.CaptureFixture) -> None:
    arguments = [str(results), '--target', '127.0.0.1', '--fail-on', 'high']
    new_only = [*arguments, '--new-only']

    assert [command.main(new_only), command.main(new_only)] == [command.FAILED, command.FAILED]
    assert '1 new finding(s) at high or above' in capsys.readouterr().out
    assert command.main([str(results), '--target', '127.0.0.1', '--fail-on', 'critical', '--new-only']) == command.PASSED

    command.main([*arguments, '--save'])

    assert command.main(new_only) == command.PASSED

    known, = client.get('/api/v1/findings').json()
    move = lambda state: client.patch(f'/api/v1/findings/{known["id"]}', json={'status': state}).raise_for_status()
    move('false_positive')

    assert command.main(new_only) == command.PASSED

    move('new')
    move('resolved')
    capsys.readouterr()

    assert command.main(new_only) == command.FAILED
    assert '(was resolved, is back)' in capsys.readouterr().out

    for wrong in (['--new-only'], [*new_only, '--save'], [str(results), '--new-only']):
        with pytest.raises(SystemExit) as stopped:
            command.main(wrong)

        assert stopped.value.code == command.BROKEN


def test_the_code_of_a_folder_is_checked(client: TestClient, results: Path, tmp_path: Path, capsys: pytest.CaptureFixture) -> None:
    project = tmp_path / 'project'
    (project / 'node_modules').mkdir(parents=True)
    (project / 'node_modules' / 'x.py').write_text('x = 1', encoding='utf-8')
    (project / 'item.php').write_text("<?php\n$db->query('SELECT 1 WHERE id = ' . $_GET['id']);\n", encoding='utf-8')
    arguments = ['--source', str(project), '--target', '127.0.0.1', '--fail-on', 'high', '--new-only']

    assert command.main(arguments) == command.FAILED
    printed = capsys.readouterr().out

    assert '[high] SQL injection in source code' in printed and '1 files checked' in printed
    assert client.get('/api/v1/findings').json() == []
    assert command.main(['--source', str(project), '--fail-on', 'high']) == command.BROKEN


def test_a_check_that_cannot_run_is_not_a_pass(results: Path, capsys: pytest.CaptureFixture) -> None:
    assert command.main([str(results), '--target', 'nowhere.test']) == command.BROKEN
    assert command.main([str(results.with_name('missing.sarif'))]) == command.BROKEN
    assert 'no target nowhere.test' in capsys.readouterr().err


def test_a_rule_the_server_does_not_know_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(command.Phantom, 'ask', lambda *_arguments: {'passed': True, 'reasons': [], 'reopened': [], 'blocking': [], 'overdue': 0})

    assert command.main(['--fail-on-exploited']) == command.BROKEN
    assert command.main([]) == command.PASSED


def test_no_answer_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv('PHANTOM', 'http://127.0.0.1:9')

    assert command.main(['--timeout', '3']) == command.BROKEN
