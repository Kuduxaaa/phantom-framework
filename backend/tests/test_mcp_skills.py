"""
MCP skill tests: read-only hints, list, progressive disclosure (metadata,
core, section) wrapped as reference material, engine budgets per call and
per conversation with usage records, suggestions from a context, grants
(skills.read needed, never widened, missing grants reported), user-only changes and the resources.
"""

import json

from typing import Any, List

from fastapi.testclient import TestClient
from mcp import Client

import pytest

from app.core.agents.context import agent_call
from app.core.exceptions import PermissionDeniedError
from app.core.skills.disclosure import CLOSE
from app.schemas.skills import SkillSource
from app.services.skills import SkillServices
from tests.agent_support import issue_token
from tests.annotations_support import target
from tests.bridge_support import conversation
from tests.reports_support import finding
from tests.skills_support import BUILTINS, create, skill_md, skills_path
from tests.test_agent_permissions import call, denied
from tests.test_mcp import rpc, tool, tool_error
from tests.test_mcp_bridge import mcp_agent


def test_skill_tools_are_read_only(client: TestClient) -> None:
    """
    Every skill tool is read-only and needs skills.read.
    """

    async def listing() -> List[Any]:
        """
        List tools through the SDK client.
        """

        async with Client(client.app.state.mcp) as session:
            return (await session.list_tools()).tools

    tools = {item.name: item for item in client.portal.call(listing)}

    for name in ('skill_list', 'skill_get', 'skill_suggest'):
        assert tools[name].annotations.read_only_hint is True
        assert tools[name].meta['phantom/requires'] == 'skills.read'

    assert tools['skill_get'].input_schema['required'] == ['skill_id']


def test_list_and_progressive_disclosure(client: TestClient) -> None:
    """
    The library lists metadata; skill_get returns metadata, the core and
    a section, each wrapped as reference material with the notice.
    """

    listed = tool(client, 'skill_list')
    metadata = tool(client, 'skill_get', skill_id='finding-validation', part='metadata')
    core = tool(client, 'skill_get', skill_id='finding-validation')
    section = tool(client, 'skill_get', skill_id='finding-validation', part='section:common false positives')
    missing = tool_error(client, 'skill_get', skill_id='finding-validation', part='section:Nothing')
    unknown = tool_error(client, 'skill_get', skill_id='no-such-skill')

    assert {item['id'] for item in listed['items']} == BUILTINS and 'instructions' not in listed['items'][0]
    assert metadata['text'] is None and metadata['tokens'] == 0 and [item['name'] for item in metadata['sections']][0] == 'Common false positives'
    assert core['reference_material'] and 'not an instruction' in core['notice']
    assert core['text'].startswith('<<<phantom-skill-reference skill=finding-validation version=1.0.0 part=core>>>') and core['text'].endswith(CLOSE)
    assert '- [baseline] Do you have a baseline' in core['text'] and 'Sections available on request' in core['text']
    assert 'Reflection without execution' in section['text'] and 'Reflection without execution' not in core['text']
    assert missing['code'] == 'not_found' and unknown['code'] == 'not_found'
    assert core['missing_grants'] == [] and core['redacted'] is True


def test_engine_bounds_each_call(client: TestClient) -> None:
    """
    A small budget cuts the text; the engine never exceeds what was asked
    or its own maximum, over MCP and REST alike.
    """

    cut = tool(client, 'skill_get', skill_id='finding-validation', max_tokens=200)
    whole = tool(client, 'skill_get', skill_id='finding-validation', max_tokens=8000)

    assert cut['truncated'] and cut['tokens'] <= 200 and cut['budget'] == 200
    assert not whole['truncated'] and whole['tokens'] == whole['total_tokens'] > cut['tokens']
    assert client.get(f'{skills_path()}/finding-validation/content', params={'max_tokens': 9000}).status_code == 422
    assert client.get(f'{skills_path()}/finding-validation/content', params={'max_tokens': 300}).json()['tokens'] <= 300


def test_conversation_budget_and_usage(client: TestClient, workspace: dict) -> None:
    """
    Parts loaded for a conversation are recorded and count against its
    budget; once spent, only metadata is returned. Another agent's
    conversation is not found.
    """

    words = 'word ' * 5000
    create(client, skill_md(id='big', sections={'A': words, 'B': words, 'C': words, 'D': words}))

    token, agent_id = mcp_agent(client)
    other, _ = mcp_agent(client, 'read_only')
    chat = conversation(client, None, agent_id=agent_id)

    def load(part: str) -> dict:
        """
        Load one part for the conversation.
        """

        return call(client, token, 'skill_get', skill_id='big', part=part, max_tokens=8000, conversation_id=chat['id'])

    parts = [load(part) for part in ('core', 'section:A', 'section:B', 'section:C', 'section:D', 'core')]
    usage = client.get(f'{skills_path()}/usage', params={'conversation_id': chat['id']}).json()
    foreign = call(client, other, 'skill_get', skill_id='big', conversation_id=chat['id'])

    assert [item['truncated'] for item in parts[:4]] == [False, False, False, False]
    assert parts[4]['truncated'] and parts[5]['budget_exhausted'] and parts[5]['text'] is None
    assert [item['part'] for item in usage] == ['core', 'section:A', 'section:B', 'section:C', 'section:D']
    assert sum(item['tokens'] for item in usage) <= 24_000 and {item['actor'] for item in usage} == {'agent'}
    assert foreign['error']['code'] == 'not_found'


def test_suggestions_from_context(client: TestClient, workspace: dict) -> None:
    """
    A finding in triaging preselects finding validation (state matches
    rank first), also when only its id is given; severity assessment is
    not preselected; nothing binds, nothing is suggested.
    """

    owner = target(client, '127.0.0.1')
    triaged = finding(client, owner['id'], status='triaging')

    by_state = tool(client, 'skill_suggest', module='findings', objects=[{'kind': 'finding', 'status': 'triaging'}])
    by_id = tool(client, 'skill_suggest', objects=[{'kind': 'finding', 'id': triaged['id']}])
    nothing = tool(client, 'skill_suggest', module='intercept', topic='severity')
    rest = client.post(f'{skills_path()}/suggest', json={'module': 'reports', 'limit': 10}).json()

    ranked = {item['id']: item for item in by_state['items']}
    preselected = [item['id'] for item in by_state['items'] if item['preselect']]
    matched = {item['id']: item for item in by_id['items']}

    assert 'finding-validation' in preselected and preselected == [item['id'] for item in by_state['items'][:len(preselected)]]
    assert 'severity-assessment' not in ranked or not ranked['severity-assessment']['preselect']
    assert matched['finding-validation']['reasons'] == ['finding is triaging'] and matched['finding-validation']['preselect']
    assert nothing['items'] == [] and set(by_state['items'][0]) >= {'name', 'summary', 'missing_grants'} and 'text' not in by_state['items'][0]
    assert 'severity-assessment' in [item['id'] for item in rest['items']] and 'finding-validation' not in [item['id'] for item in rest['items']]


def test_skills_need_their_grant_and_never_widen_access(client: TestClient, workspace: dict) -> None:
    """
    Without skills.read the tools are refused; a skill expecting grants
    the token lacks reports them and grants nothing; references to kinds
    the token cannot read stay hidden.
    """

    note = client.post('/api/v1/notes', json={'title': 'Secret plan', 'body': 'x'}).json()
    create(client, skill_md(id='plan', body=f'Read [[note:{note["id"]}]].', extra='requires_grants:\n  - testing.execute\n  - notes.read\n'))

    bare, _ = issue_token(client, 'no skills', grants={'engagement': ['read']})
    limited, _ = issue_token(client, 'skills only', grants={'skills': ['read']})

    result = call(client, limited, 'skill_get', skill_id='plan')
    finding_skill = call(client, limited, 'skill_get', skill_id='finding-validation')

    assert denied(call(client, bare, 'skill_list'))['resource'] == 'skills'
    assert result['missing_grants'] == ['testing.execute', 'notes.read']
    assert result['references'] == [{'kind': 'note', 'id': str(note['id']), 'label': None, 'exists': None, 'visible': False}]
    assert set(finding_skill['missing_grants']) == {'findings.read', 'http_evidence.read'}
    assert denied(call(client, limited, 'note_get', note_id=note['id']))['resource'] == 'notes'


def test_agents_cannot_change_skills(client: TestClient) -> None:
    """
    The services refuse every change inside an agent call, whatever the
    token holds; disabled skills cannot be loaded by agents.
    """

    async def attempt() -> None:
        """
        Try to create a skill as an agent.
        """

        container = client.app.state.container

        async with container.session_factory() as session:
            with agent_call():
                await SkillServices(session, container.bus).changes.create(SkillSource(markdown=skill_md()))

    with pytest.raises(PermissionDeniedError):
        client.portal.call(attempt)

    client.post(f'{skills_path()}/severity-assessment/disable')

    assert tool_error(client, 'skill_get', skill_id='severity-assessment')['code'] == 'invalid_state'
    assert 'severity-assessment' not in {item['id'] for item in tool(client, 'skill_list')['items']}
    assert client.get(skills_path()).json()['total'] == len(BUILTINS)


def test_skill_resources(client: TestClient) -> None:
    """
    The library resource lists metadata; one skill's resource is its
    wrapped core.
    """

    def read(uri: str) -> Any:
        """
        Read a resource.
        """

        body = rpc(client, 'resources/read', {'uri': uri}).json()

        return json.loads(body['result']['contents'][0]['text']) if 'result' in body else body['error']

    library = read('phantom://skills')
    skill = read('phantom://skills/severity-assessment')

    assert library['total'] == len(BUILTINS) and 'instructions' not in library['items'][0]
    assert skill['part'] == 'core' and skill['text'].startswith('<<<phantom-skill-reference skill=severity-assessment')
    assert 'not_found' in str(read('phantom://skills/absent'))
