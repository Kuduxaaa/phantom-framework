"""
The Skills Engine registry (`docs/design/skills-engine.md`), shared by
REST, MCP, the Bridge and model providers.

| Module | Concern |
|---|---|
| `access` | Libraries, effective skills of a workspace, the user-only guard, events |
| `checks` | Dependencies, capabilities, the reader's grants, references |
| `writer` | Reviewing content against the registry, storing versions |
| `registry_service` | Discovery, search, categories, one skill |
| `change_service` | Create, save, copy, enable, disable, delete (user only) |
| `version_service` | History, one version, diff, restore |
| `transfer_service` | Validate, import and export `SKILL.md` |
| `suggest_service` | Suggestions from a workspace context |
| `content_service` | Disclosure under a budget, usage |
| `seed` | The built-in collection, synced at startup |
| `views` | API representations |
| `facade` | The services of one unit of work |
"""

from app.services.skills.access import DELETED_EVENT, EVENT
from app.services.skills.facade import SkillServices
from app.services.skills.seed import BUILTIN_DIR, sync_builtin_skills
from app.services.skills.transfer_service import SkillExport


__all__ = [
    'BUILTIN_DIR',
    'DELETED_EVENT',
    'EVENT',
    'SkillExport',
    'SkillServices',
    'sync_builtin_skills',
]
