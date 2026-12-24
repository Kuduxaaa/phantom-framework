"""
MCP report tool tests: the tools and their hints, agent drafts recorded
with actor agent, comments by an agent, redaction of everything an agent
reads, placeholders refused, and the policy that finalising, reopening
and exporting stay the user's.
"""

from typing import Any, List

import pytest

from fastapi.testclient import TestClient
from mcp import Client

from app.core.exceptions import PermissionDeniedError
from app.core.redaction import agent_call
from app.core.reports.kinds import RenderFormat, ReportStatus
from app.schemas.reports import StatusChange
from app.services.reports import ReportServices
from tests.notes_support import JWT
from tests.reports_support import call, complete_pentest, engagement, get_report, move, report_url, sections_of
from tests.test_mcp import tool, tool_error


def test_report_tools_and_hints(client: TestClient) -> None:
    """
    Readers are read-only; drafting tools are not destructive; there is
    no tool to finalise, reopen, export, snapshot, delete or reorder.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}
    names = {name for name in tools if name.startswith('report_')}

    assert names == {
        'report_templates', 'report_list', 'report_get', 'report_create', 'report_section_add',
        'report_section_update', 'report_section_revisions', 'report_comment_add', 'report_validate', 'report_render', 'report_status', 'report_export',
    }

    for name in ('report_templates', 'report_list', 'report_get', 'report_section_revisions', 'report_validate', 'report_render', 'report_export'):
        assert tools[name].annotations.read_only_hint is True

    for name in ('report_create', 'report_section_add', 'report_section_update', 'report_comment_add', 'report_status'):
        assert tools[name].annotations.read_only_hint is False and tools[name].annotations.destructive_hint is False


def test_agent_drafts_and_comments_with_actor_agent(client: TestClient, workspace: dict) -> None:
    """
    An agent creates a report from findings, writes and appends to
    sections and comments; the REST records show actor and author agent.
    """

    data = engagement(client, workspace)
    templates = tool(client, 'report_templates')['templates']
    created = tool(client, 'report_create', template='bug_bounty', finding_ids=[data['high']['id']])
    summary = created['sections'][0]

    written = tool(client, 'report_section_update', report_id=created['id'], section_id=summary['id'], body='Agent summary.')
    grown = tool(client, 'report_section_update', report_id=created['id'], section_id=summary['id'], append='More.')
    added = tool(client, 'report_section_add', report_id=created['id'], kind='custom', title='Agent notes', body='Hi')
    comment = tool(client, 'report_comment_add', report_id=created['id'], body='Check CVSS', section_id=summary['id'])
    listed = tool(client, 'report_list')['items']
    stored = get_report(client, created['id'])

    assert [item['name'] for item in templates] == ['bug_bounty', 'pentest', 'executive', 'custom']
    assert created['actor'] == 'agent' and sections_of(created, 'finding')[0]['finding_id'] == data['high']['id']
    assert written['body'] == 'Agent summary.' and grown['body'] == 'Agent summary.\n\nMore.' and added['actor'] == 'agent'
    assert comment['author'] == 'agent' and listed[0]['id'] == created['id'] and stored['actor'] == 'agent'
    assert tool(client, 'report_validate', report_id=created['id'])['ok'] is False


def test_agents_read_reports_redacted_and_cannot_write_placeholders(client: TestClient, workspace: dict) -> None:
    """
    Bodies, previews and validation reach agents masked; reveal is
    refused unless allowed; text with a placeholder is refused.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    summary = report['sections'][0]

    call(client, 'PATCH', f'{report_url(report["id"])}/sections/{summary["id"]}', body=f'Authorization: Bearer {JWT}')

    fetched = tool(client, 'report_get', report_id=report['id'])
    rendered = tool(client, 'report_render', report_id=report['id'], format='html', view='executive')
    checked = tool(client, 'report_validate', report_id=report['id'])
    denied = tool_error(client, 'report_get', report_id=report['id'], reveal_secrets=True)
    masked = tool_error(
        client, 'report_section_update',
        report_id=report['id'], section_id=summary['id'], body=fetched['sections'][0]['body'],
    )

    assert JWT not in str([fetched, rendered, checked]) and fetched['redacted'] is True and '••••' in fetched['sections'][0]['body']
    assert rendered['format'] == 'html' and rendered['view'] == 'executive' and '<!doctype html>' in rendered['content']
    assert denied['code'] == 'permission_denied' and masked['code'] == 'invalid_value' and masked['details'] == {'field': 'body'}


def test_agents_without_grants_cannot_finalise_reopen_or_export(client: TestClient, workspace: dict) -> None:
    """
    Inside the call of an agent without `reports.update` and
    `reports.export` the services refuse finalising, reopening and
    export; the user then finalises, and the final report refuses the
    agent's edits.
    """

    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    move(client, report['id'], 'in_review')

    async def as_agent(action: str) -> None:
        """
        Run one forbidden action as an agent would.
        """

        async with client.app.state.container.session_factory() as session:
            services = ReportServices(session, client.app.state.container.bus)

            with agent_call():
                if action == 'final':
                    await services.review.move(report['id'], StatusChange(status=ReportStatus.FINAL))

                elif action == 'reopen':
                    await services.review.move(report['id'], StatusChange(status=ReportStatus.DRAFT))

                else:
                    await services.renders.export(report['id'], RenderFormat.MARKDOWN, None, None, True)

    for action in ('final', 'export'):
        with pytest.raises(PermissionDeniedError):
            client.portal.call(as_agent, action)

    move(client, report['id'], 'final')

    with pytest.raises(PermissionDeniedError):
        client.portal.call(as_agent, 'reopen')

    locked = tool_error(client, 'report_section_add', report_id=report['id'], kind='custom')
    comment = tool(client, 'report_comment_add', report_id=report['id'], body='Reviewed by agent')

    assert locked['code'] == 'invalid_state' and comment['author'] == 'agent'
    assert get_report(client, report['id'])['status'] == 'final'


def test_reports_cannot_embed_what_the_agent_cannot_read(client: TestClient, workspace: dict) -> None:
    """
    A token with report grants but no notes, findings or HTTP evidence
    grant cannot pull those objects into a report it then renders.
    """

    from tests.agent_support import issue_token
    from tests.test_agent_permissions import call, denied

    data = engagement(client, workspace)
    writer, _token = issue_token(client, grants={'reports': ['read', 'create', 'update']})
    report = call(client, writer, 'report_create', template='custom', finding_ids=[])

    assert denied(call(client, writer, 'report_section_add', report_id=report['id'], kind='custom', note_id=data['note']['id']))['resource'] == 'notes'
    assert denied(call(client, writer, 'report_section_add', report_id=report['id'], kind='finding', finding_id=data['high']['id']))['resource'] == 'findings'
    assert denied(call(client, writer, 'report_section_add', report_id=report['id'], kind='evidence', evidence_flow_ids=data['flows'][:1]))['resource'] == 'http_evidence'
    assert denied(call(client, writer, 'report_create', template='custom', finding_ids=[], note_ids=[data['note']['id']]))['resource'] == 'notes'
