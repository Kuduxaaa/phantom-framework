"""
What each workflow node does (`app/core/workflows/nodes.py`).

Every node goes through the same application services as the interface,
so the checks there apply when the step runs: workspace isolation, scope,
the engagement rules, the emergency stop. A dry run calls `simulate`
for nodes that change data, which passes findings through and reports
what would happen without doing it.
"""

from collections import Counter
from dataclasses import dataclass
from typing import Any, Dict, List

from sqlalchemy import select

from app.core.exceptions import InvalidValueError, NotFoundError
from app.core.workflows.nodes import NODES
from app.models import Finding, Target
from app.models.bounty import BountyProgram
from app.models.finding import Severity
from app.repositories import FindingFilter
from app.schemas.finding import FindingBatch
from app.schemas.reports.report import ReportCreate
from app.schemas.scan import ScanCreate
from app.services.bounty_service import BountyService
from app.services.finding_service import FindingService
from app.services.notifications import notify
from app.services.reports.report_service import ReportService
from app.services.scan_service import ScanService
from app.services.target_service import TargetService


RANK = {severity.value: index for index, severity in enumerate((Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL))}


@dataclass
class StepContext:
    container: Any
    run_id:    int
    step_id:   str


async def severities(session: Any, ids: List[int]) -> Dict[int, str]:
    if not ids:
        return {}

    rows = await session.execute(select(Finding.id, Finding.severity).join(Target, Finding.target_id == Target.id).where(Finding.id.in_(ids)))

    return {ident: (severity.value if hasattr(severity, 'value') else str(severity)) for ident, severity in rows}


def summary(found: Dict[int, str]) -> str:
    counted = Counter(found.values())
    parts = [f'{counted[name]} {name}' for name in sorted(counted, key=lambda name: -RANK.get(name, 0))]

    return f'{len(found)} finding{"s" if len(found) != 1 else ""}' + (': ' + ', '.join(parts) if parts else '')


async def execute(kind: str, context: StepContext, params: Dict[str, Any], inputs: Dict[str, Any]) -> Dict[str, Any]:
    """
    Run one node for real; its outputs.
    """

    container = context.container
    values = NODES[kind].params.model_validate(params)

    async with container.session_factory() as session:
        bus = container.bus

        if kind == 'findings.select':
            listed = await FindingService(session, bus).list(FindingFilter(severities=values.severities, statuses=values.statuses, search=values.search))

            return {'findings': [item.id for item in listed][:values.limit]}

        if kind == 'findings.minimum':
            found = await severities(session, inputs['findings'])
            floor = RANK[values.minimum.value]

            return {'findings': [ident for ident in inputs['findings'] if RANK.get(found.get(ident, ''), -1) >= floor]}

        if kind == 'findings.set_status':
            if inputs['findings']:
                await FindingService(session, bus).batch(FindingBatch(ids=inputs['findings'][:500], status=values.status))

            return {'findings': inputs['findings']}

        if kind == 'findings.summarize':
            found = await severities(session, inputs['findings'])

            return {'count': len(found), 'text': summary(found)}

        if kind == 'report.create':
            if not inputs['findings']:
                raise InvalidValueError('No findings reached this step, so there is nothing to report')

            report = await ReportService(session, bus).create(ReportCreate(title=values.title, template=values.template, finding_ids=inputs['findings'][:200]))

            return {'report': report.id}

        if kind == 'notify':
            await notify(session, bus, 'workflow', values.title, inputs.get('text'), '/workflows', f'workflow:{context.run_id}:{context.step_id}')

            return {}

        if kind == 'program.refresh':
            program = (await session.execute(select(BountyProgram).limit(1))).scalar_one_or_none()

            if program is None:
                raise NotFoundError('Program', 'linked')

            service = BountyService(session, bus, container.settings, transport=getattr(container, 'bounty_transport', None))
            snapshot = await service.refresh_scope(program.id)

            return {'text': 'Scope widened; it waits for you to adopt it' if snapshot.widened else 'Scope read; nothing waits for you'}

        if kind == 'scan.start':
            target = await TargetService(session, bus).targets.find_by_identifier(values.target)

            if target is None:
                raise NotFoundError('Target', values.target)

            scan = await ScanService(session, bus, container.runner, container.registry).create(ScanCreate(target_id=target.id, url=values.url))

            return {'scan': scan.id}

    raise InvalidValueError(f'Unknown node {kind!r}')


def outcome(kind: str, title: str, params: Dict[str, Any], inputs: Dict[str, Any], produced: Dict[str, Any], tried: bool) -> str:
    """
    What a step did, or in a dry run would do, for the run log.
    """

    def counted(ids: Any) -> str:
        return f'{len(ids or [])} finding{"" if len(ids or []) == 1 else "s"}'

    if kind == 'notify':
        text = ': '.join(str(part) for part in (params.get('title'), inputs.get('text')) if part)

        return f'{title}: {"would send" if tried else "sent"} "{text}"'

    if kind == 'findings.set_status':
        return f'{title}: {"would set" if tried else "set"} {counted(inputs.get("findings"))} to {params.get("status")}'

    if kind == 'report.create':
        return f'{title}: {"would write" if tried else "wrote"} a report on {counted(inputs.get("findings"))}'

    if kind == 'scan.start':
        return f'{title}: {"would scan" if tried else "started on"} {params.get("url") or params.get("target")}'

    if produced.get('text'):
        return f'{title}: {produced["text"]}'

    if 'findings' in produced:
        return f'{title}: {counted(produced["findings"])}'

    return f'{title} done'


async def simulate(kind: str, context: StepContext, params: Dict[str, Any], inputs: Dict[str, Any]) -> Dict[str, Any]:
    """
    What a node that changes data would hand on, without changing
    anything.
    """

    if kind in ('findings.set_status',):
        return {'findings': inputs['findings']}

    if kind == 'program.refresh':
        return {'text': '(dry run) the scope would be read'}

    return {port.name: None for port in NODES[kind].outputs}
