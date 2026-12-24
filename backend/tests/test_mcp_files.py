"""
MCP file tool tests: hints, agent attribution, redaction of names and
text, placeholders refused, binary and quarantined content never sent,
concurrency, grants (files alone, notes for note-backed files, none),
workspace isolation and the user-only purge.
"""

from typing import Any, List

import pytest

from fastapi.testclient import TestClient
from mcp import Client

from app.core.agents.context import agent_call
from app.core.exceptions import PermissionDeniedError
from app.services.files import FileServices
from tests.agent_support import issue_token
from tests.annotations_support import finding, target, scoped_workspace
from tests.files_support import ELF, PNG, create, get, upload
from tests.notes_support import JWT, read as read_note
from tests.test_agent_permissions import call, denied
from tests.test_mcp import tool, tool_error
from tests.test_mcp_redaction import set_policy


def test_file_tools_carry_hints(client: TestClient) -> None:
    """
    Readers are read-only, file_delete is destructive.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    for name in ('file_list', 'file_get', 'file_read', 'file_revisions', 'file_folder_list', 'file_stats'):
        assert tools[name].annotations.read_only_hint is True

    for name in ('file_create', 'file_update', 'file_write', 'file_folder_create'):
        assert tools[name].annotations.read_only_hint is False and tools[name].annotations.destructive_hint is False

    assert tools['file_delete'].annotations.destructive_hint is True
    assert tools['file_write'].input_schema['required'] == ['file_id', 'text']


def test_agent_files_match_rest_and_record_the_agent(client: TestClient, workspace: dict) -> None:
    """
    Files an agent creates and changes are the REST records, attributed
    to the agent; a stale version is a conflict.
    """

    shelf = tool(client, 'file_folder_create', name='Evidence')
    created = tool(client, 'file_create', path='Evidence/recon.txt', text='ports: 80, 443')
    listed = tool(client, 'file_list', folder_id=shelf['id'])
    read = tool(client, 'file_read', file_id=created['id'])
    saved = tool(client, 'file_write', file_id=created['id'], text='ports: 80', expected_version=read['version'])
    stale = tool_error(client, 'file_write', file_id=created['id'], text='x', expected_version=1)
    moved = tool(client, 'file_update', file_id=created['id'], folder_id=0, name='ports.txt')
    revisions = tool(client, 'file_revisions', file_id=created['id'])['revisions']
    rest = get(client, created['id'])

    assert created['actor'] == 'agent' and created['creator'] == 'agent' and created['agent_id'] is not None
    assert created['folder_id'] == shelf['id'] and [item['id'] for item in listed['items']] == [created['id']]
    assert read['text'] == 'ports: 80, 443' and saved['revision'] == 2 and stale['code'] == 'conflict'
    assert moved['folder_id'] is None and rest['name'] == 'ports.txt' and rest['agent_id'] == created['agent_id']
    assert [item['actor'] for item in revisions] == ['agent', 'agent']
    assert [item['name'] for item in tool(client, 'file_folder_list')['folders']] == ['Evidence']
    assert tool(client, 'file_stats')['files'] == 1


def test_text_is_redacted_and_placeholders_are_refused(client: TestClient, workspace: dict) -> None:
    """
    Credentials in file text and names reach agents masked; writing the
    masked text back is refused; reveal follows the policy.
    """

    file = create(client, name='headers.txt', text=f'Authorization: Bearer {JWT}\n')
    read = tool(client, 'file_read', file_id=file['id'])

    assert JWT not in str(read) and '••••' in read['text'] and read['redacted'] is True
    assert tool_error(client, 'file_write', file_id=file['id'], text=read['text'])['details'] == {'field': 'text'}
    assert tool_error(client, 'file_read', file_id=file['id'], reveal_secrets=True)['code'] == 'permission_denied'

    set_policy(client, mcp={'mode': 'redact', 'allow_reveal_argument': True}, export={'mode': 'redact'})

    assert JWT in tool(client, 'file_read', file_id=file['id'], reveal_secrets=True)['text']


def test_binary_and_quarantined_content_is_never_sent(client: TestClient, workspace: dict) -> None:
    """
    Agents get metadata of binary and executable files, never content.
    """

    image = upload(client, 'shot.png', PNG)
    program = upload(client, 'notes.txt', ELF)

    binary = tool_error(client, 'file_read', file_id=image['id'])
    quarantined = tool_error(client, 'file_read', file_id=program['id'])
    meta = tool(client, 'file_get', file_id=program['id'])

    assert binary['details']['reason'] == 'binary' and quarantined['details'] == {'reason': 'quarantined'}
    assert meta['quarantined'] is True and meta['sha256'] == program['sha256'] and 'text' not in meta


def test_note_backed_files_need_notes_grants(client: TestClient, workspace: dict) -> None:
    """
    A files grant alone handles plain files but never reaches notes
    through Markdown files.
    """

    files_only, _token = issue_token(client, grants={'files': ['read', 'create', 'update', 'delete']})
    note_file = create(client, name='Plan.md', text='# Plan')

    made = call(client, files_only, 'file_create', name='a.txt', text='plain')

    assert made['actor'] == 'agent'
    assert denied(call(client, files_only, 'file_create', name='b.md', text='# B')) == {
        'resource': 'notes', 'action': 'create',
    }
    assert denied(call(client, files_only, 'file_read', file_id=note_file['id']))['resource'] == 'notes'
    assert denied(call(client, files_only, 'file_write', file_id=note_file['id'], text='x'))['action'] == 'update'
    assert denied(call(client, files_only, 'file_delete', file_id=note_file['id']))['resource'] == 'notes'
    assert read_note(client, note_file['note_id'])['body'] == '# Plan'

    full, _token = issue_token(client, grants={'files': ['read', 'update'], 'notes': ['read', 'update']})
    written = call(client, full, 'file_write', file_id=note_file['id'], text='# Plan\n\nagent step')

    assert written['actor'] == 'agent' and read_note(client, note_file['note_id'])['body'].endswith('agent step')


def test_grants_and_workspaces_are_enforced(client: TestClient) -> None:
    """
    No files grant, no access; read-only reads.
    """

    scoped_workspace(client)
    file = create(client, name='a.txt', text='x')

    nothing, _token = issue_token(client, grants={'notes': ['read']})
    reader, _token = issue_token(client, preset='read_only')

    assert denied(call(client, nothing, 'file_list')) == {'resource': 'files', 'action': 'read'}
    assert call(client, reader, 'file_read', file_id=file['id'])['text'] == 'x'
    assert denied(call(client, reader, 'file_create', name='b.txt', text='y'))['action'] == 'create'
    assert denied(call(client, reader, 'file_delete', file_id=file['id']))['action'] == 'delete'


def test_agents_trash_but_never_purge(client: TestClient, workspace: dict) -> None:
    """
    file_delete moves to the trash; purging refuses inside agent calls.
    """

    file = create(client, name='a.txt', text='x')
    trashed = tool(client, 'file_delete', file_id=file['id'])

    assert trashed['state'] == 'trashed'

    async def purge() -> None:
        """
        Purge as an agent, through the service.
        """

        container = client.app.state.container

        with agent_call():
            async with container.session_factory() as session:
                await FileServices(session, container.bus, container.files).lifecycle.purge(file['id'])

    with pytest.raises(PermissionDeniedError):
        client.portal.call(purge)

    assert get(client, file['id'])['state'] == 'trashed'


def test_agents_attach_files_with_the_object_grant(client: TestClient, workspace: dict) -> None:
    """
    Attaching and detaching need `files.update` and the object's update
    grant; the attachment records the agent, and listing needs
    `files.read` and the object's read.
    """

    issue = finding(client, target(client, '127.0.0.1')['id'])
    file = create(client, name='proof.txt', text='200 OK')

    files_only, _token = issue_token(client, grants={'files': ['read', 'update']})
    reviewer, _token = issue_token(client, grants={'files': ['read'], 'findings': ['read', 'update']})
    triager, _token = issue_token(client, grants={'files': ['read', 'update'], 'findings': ['read']})
    writer, _token = issue_token(client, grants={'files': ['read', 'update'], 'findings': ['read', 'update']})

    assert denied(call(client, files_only, 'file_attach', file_id=file['id'], kind='finding', object_id=issue['id']))['resource'] == 'findings'
    assert denied(call(client, reviewer, 'file_attach', file_id=file['id'], kind='finding', object_id=issue['id']))['resource'] == 'files'
    assert denied(call(client, triager, 'file_attach', file_id=file['id'], kind='finding', object_id=issue['id']))['action'] == 'update'

    made = call(client, writer, 'file_attach', file_id=file['id'], kind='finding', object_id=issue['id'], note='proof')
    listed = call(client, reviewer, 'file_attachments', kind='finding', object_id=issue['id'])
    where = call(client, reviewer, 'file_attachments', file_id=file['id'])
    hidden = call(client, files_only, 'file_attachments', file_id=file['id'])

    assert made['created'] is True and made['attachment']['actor'] == 'agent' and made['attachment']['revision'] == 1
    assert [item['id'] for item in listed['attachments']] == [made['attachment']['id']] == [item['id'] for item in where['attachments']]
    assert hidden['attachments'] == []
    assert denied(call(client, triager, 'file_detach', attachment_id=made['attachment']['id']))['action'] == 'update'
    assert call(client, writer, 'file_detach', attachment_id=made['attachment']['id']) == {'detached': made['attachment']['id']}


def test_a_slice_cannot_start_inside_a_secret(client: TestClient, workspace: dict) -> None:
    """
    Redaction runs over the whole text before slicing: a read that starts
    after a private key's header still gets the key masked.
    """

    body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7' * 4
    pem = f'-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n'
    file = create(client, name='key.txt', text=f'config\n{pem}')
    start = len('config\n-----BEGIN PRIVATE KEY-----\n')

    for offset in (0, start, start + 5):
        read = tool(client, 'file_read', file_id=file['id'], offset=offset, length=400)

        assert body[:40] not in read['text'] and body[10:50] not in read['text']


def test_attachment_records_are_redacted(client: TestClient, workspace: dict) -> None:
    """
    Attachment names, notes and labels reach agents masked.
    """

    issue = finding(client, target(client, '127.0.0.1')['id'], title=f'Leak {JWT}')
    file = create(client, name='proof.txt', text='200 OK')
    made = tool(client, 'file_attach', file_id=file['id'], kind='finding', object_id=issue['id'], note=f'token {JWT}')
    listed = tool(client, 'file_attachments', kind='finding', object_id=issue['id'])

    assert JWT not in str(made) and JWT not in str(listed)
    assert listed['attachments'][0]['note'].startswith('token ')
