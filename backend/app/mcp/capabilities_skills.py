"""
Capability manifest entries of the Skills Engine
(`docs/design/skills-engine.md`).

The Skills page (phase 2) calls both trees: the global library through
`skillsApi` and the active vault's view through `vaultSkillsApi`. The
composer's Skills menu suggests skills for the view and attaches
picked ones as `skill` references. Every
route exists on the global library and on a vault's view of it.
"""

from typing import Tuple

from app.mcp.capabilities import Capability


PAGE = ('gui', 'Skills page (rail, G K): library, overview, SKILL.md editor, versions')


def gui(*functions: str) -> Tuple[str, ...]:
    """
    One set of interface calls on both libraries.

    Args:
        *functions: Function names shared by `skillsApi` and `vaultSkillsApi`.

    Returns:
        The calls of both groups.
    """

    return tuple(f'{group}.{function}' for group in ('skillsApi', 'vaultSkillsApi') for function in functions)

TREES = ('/skills', '/vaults/{vault_id}/skills')


def skill_routes(*routes: str) -> Tuple[str, ...]:
    """
    One set of skill routes on both trees.

    Args:
        *routes: `METHOD /path` below the tree prefix ('' for the tree).

    Returns:
        Every route on both trees.
    """

    found = []

    for tree in TREES:
        for route in routes:
            method, path = route.split(' ', 1) if ' ' in route else (route, '')
            found.append(f'{method} {tree}{path}')

    return tuple(found)


TESTS = ('test_skills_api.py', 'test_skills_transfer.py', 'test_mcp_skills.py')

SKILLS = (
    Capability(
        name   = 'Skill library (list, search, categories, read, checks)',
        rest   = skill_routes('GET', 'GET /categories', 'GET /{skill_id}'),
        mcp    = ('skill_list', 'phantom://skills', 'phantom://skills/{skill_id}'),
        gui    = gui('list', 'categories', 'get'),
        tests  = ('test_skills_api.py', 'test_mcp_skills.py'),
        policy = 'Read-only for agents (skills.read); workspace skills need the workspace; references resolved through the reader\'s grants',
        notes  = (
            ('mcp', 'metadata; resources cover built-in and global skills, workspace skills through the tools'),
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
            ('gui', 'New, Customize (copy a built-in skill into the library), Copy to workspace, the on switch (per workspace in a workspace view), delete in the row or head'),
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
        gui    = (*gui('validate', 'import'), 'link:library:/skills/{}/export', 'link:library:/vaults/{}/skills/{}/export'),
        tests  = TESTS,
        policy = 'Imports untrusted: schema, limits, references, active content and instruction scanning; critical flags refused; no executable content',
        notes  = (
            ('mcp', 'user actions; no tool'),
            ('gui', 'SKILL.md tab validates while typing; Import in the library header; Export in the head and row menu'),
        ),
    ),
)
