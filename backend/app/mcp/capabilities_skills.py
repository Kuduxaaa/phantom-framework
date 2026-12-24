"""
Capability manifest entries of the Skills Engine
(`docs/design/skills-engine.md`).

The Skills page calls the library through `skillsApi`. The composer's
Skills menu suggests skills for the view and attaches picked ones as
`skill` references.
"""

from typing import Tuple

from app.mcp.capabilities import Capability


PAGE = ('gui', 'Skills page (rail, G K): library, overview, SKILL.md editor, versions')


def gui(*functions: str) -> Tuple[str, ...]:
    """
    Interface calls of the skill library.

    Args:
        *functions: Function names of `skillsApi`.

    Returns:
        The calls.
    """

    return tuple(f'skillsApi.{function}' for function in functions)


def skill_routes(*routes: str) -> Tuple[str, ...]:
    """
    Routes of the skill library.

    Args:
        *routes: `METHOD /path` below `/skills` (none for the library itself).

    Returns:
        The full routes.
    """

    found = []

    for route in routes:
        method, path = route.split(' ', 1) if ' ' in route else (route, '')
        found.append(f'{method} /skills{path}')

    return tuple(found)


TESTS = ('test_skills_api.py', 'test_skills_transfer.py', 'test_mcp_skills.py')

SKILLS = (
    Capability(
        name   = 'Skill library (list, search, categories, read, checks)',
        rest   = skill_routes('GET', 'GET /categories', 'GET /{skill_id}'),
        mcp    = ('skill_list', 'phantom://skills', 'phantom://skills/{skill_id}'),
        gui    = gui('list', 'categories', 'get'),
        tests  = ('test_skills_api.py', 'test_mcp_skills.py'),
        policy = 'Read-only for agents (skills.read); references resolved through the reader\'s grants',
        notes  = (
            ('mcp', 'metadata; resources cover every skill'),
            PAGE,
        ),
    ),
    Capability(
        name   = 'Skill disclosure and suggestions (metadata, core, section; usage)',
        rest   = skill_routes('GET /{skill_id}/content', 'POST /suggest', 'GET /usage'),
        mcp    = ('skill_get', 'skill_suggest'),
        gui    = gui('suggest', 'usage'),
        tests  = ('test_mcp_skills.py', 'test_skills_core.py'),
        policy = 'Wrapped as reference material, never policy; token budget per call and per conversation enforced by the engine; skills grant nothing, missing grants reported',
        notes  = (
            ('mcp', 'redacted by the MCP policy; disabled skills cannot be loaded; usage recorded per conversation'),
            ('gui', 'composer Skills menu: suggestions for the view and every skill that is on; a pick is a `skill` reference the agent loads with skill_get; the conversation header lists the skills it loaded (parts, tokens)'),
        ),
    ),
    Capability(
        name   = 'Skill authoring (create, save, copy, enable, disable, delete)',
        rest   = skill_routes(
            'POST', 'PUT /{skill_id}', 'DELETE /{skill_id}',
            'POST /{skill_id}/enable', 'POST /{skill_id}/disable', 'POST /{skill_id}/copy',
        ),
        gui    = gui('create', 'save', 'remove', 'enable', 'disable', 'copy'),
        tests  = ('test_skills_api.py', 'test_mcp_skills.py'),
        policy = 'User only (agent transports and agent calls refused); built-in skills read-only; every save a new immutable version',
        notes  = (
            ('mcp', 'user actions; no tool'),
            ('gui', 'New, Customize (copy a built-in skill into the library), the on switch, delete in the row or head'),
        ),
    ),
    Capability(
        name   = 'Skill versions (history, diff, restore)',
        rest   = skill_routes(
            'GET /{skill_id}/versions', 'GET /{skill_id}/versions/{number}',
            'GET /{skill_id}/diff', 'POST /{skill_id}/versions/{number}/restore',
        ),
        gui    = gui('versions', 'version', 'diff', 'restore'),
        tests  = ('test_skills_api.py',),
        policy = 'Versions immutable; restore copies forward as a new version; restore is a user action',
        notes  = (
            ('mcp', 'not exposed; agents read the current version'),
            ('gui', 'Versions tab: history, diff against the current version, restore'),
        ),
    ),
    Capability(
        name   = 'Skill validation, import and export (SKILL.md)',
        rest   = skill_routes('POST /validate', 'POST /import', 'GET /{skill_id}/export'),
        gui    = (*gui('validate', 'import'), 'link:library:/skills/{}/export'),
        tests  = TESTS,
        policy = 'Imports untrusted: schema, limits, references, active content and instruction scanning; critical flags refused; no executable content',
        notes  = (
            ('mcp', 'user actions; no tool'),
            ('gui', 'SKILL.md tab validates while typing; Import in the library header; Export in the head and row menu'),
        ),
    ),
)
