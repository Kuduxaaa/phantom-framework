"""
Skill helpers shared by the Skills Engine tests: a `SKILL.md` builder
and REST shortcuts that go through the running test application.
"""

from typing import Any, Dict, List, Optional

from fastapi.testclient import TestClient

from app.services.skills.seed import BUILTIN_DIR


BUILTINS = {path.stem for path in BUILTIN_DIR.glob('*.md')}


def skill_md(
    id:           str = 'login-review',
    version:      str = '1.0.0',
    summary:      str = 'Review a login flow for weak session handling.',
    body:         str = '# Login review\n\nCompare the session cookie before and after login.',
    sections:     Optional[Dict[str, str]] = None,
    extra:        str = '',
    category:     str = 'custom',
    checklist:    Optional[List[str]] = None,
    modules:      str = '[proxy]',
    provenance:   bool = True,
) -> str:
    """
    A `SKILL.md` text.

    Args:
        id: Skill id.
        version: Semantic version.
        summary: One-line summary.
        body: Core Markdown.
        sections: Section name -> body.
        extra: Front matter lines added before the checklist.
        category: Category id.
        checklist: Check ids (each gets a question).
        modules: `applies_to.modules` as YAML.
        provenance: Include a provenance block.

    Returns:
        The file text.
    """

    checks = ''.join(f'  - id: {item}\n    check: Is {item} confirmed?\n' for item in (checklist if checklist is not None else ['cookie']))
    origin = 'provenance:\n  author: Tester\n  origin: user\n  license: CC-BY-4.0\n' if provenance else ''
    front = (
        f'---\nid: {id}\nname: Login review\nsummary: {summary}\ncategory: {category}\nversion: {version}\n'
        f'applies_to:\n  modules: {modules}\n{extra}{origin}' + (f'checklist:\n{checks}' if checks else '') + '---\n'
    )
    tail = ''.join(f'\n## Section: {name}\n\n{text}\n' for name, text in (sections or {}).items())

    return f'{front}\n{body}\n{tail}'


def create(client: TestClient, text: str, expected: int = 201) -> Dict[str, Any]:
    """
    Create a skill from Markdown through REST.
    """

    prefix = '/api/v1/skills'
    response = client.post(prefix, json={'markdown': text})

    assert response.status_code == expected, response.text

    return response.json()


def skills_path() -> str:
    """
    The REST prefix of a library.
    """

    return '/api/v1/skills'
