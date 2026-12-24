"""
Adaptive research engine.

The last stage of a scan: a model reads what the earlier stages found,
forms hypotheses and tests them one by one
(`docs/guides/scan-research.md`). The work itself is
`app.runtime.research`; the runner hands it in as the `research` input. A
scan without it, or whose research cannot run, goes on without this stage.
"""

from typing import Any, Dict

from app.engines.base import Engine, ScanContext
from app.engines.registry import engine_registry


@engine_registry.register
class ResearchEngine(Engine):
    """
    Forms hypotheses about the target and tests them.
    """

    name = 'research'
    title = 'Adaptive research'
    description = 'Forms hypotheses from what the scan found and tests them one by one with your connected model'
    consumes = ('endpoints',)

    async def run(self, context: ScanContext) -> Dict[str, Any]:
        """
        Research the target, if the runner provided the means.
        """

        research = context.inputs.get('research')

        if research is None:
            return {'status': 'skipped', 'reason': 'unavailable'}

        return await research(context)
