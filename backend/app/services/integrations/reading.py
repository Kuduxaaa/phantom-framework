"""
What a question from Slack or Linear can reach: four functions that read,
and nothing of the MCP registry.

They return few fields on purpose. A finding comes without its proof of
concept and evidence, a scan without its configuration: those hold
requests, responses and session headers.
"""

from dataclasses import replace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from pydantic import Field, ValidationError
from sqlalchemy import func, or_, select
from sqlalchemy.orm import selectinload

from app.agents.providers.types import ToolSpec
from app.core.agents.permissions import Action, Resource
from app.core.agents.presets import grants
from app.core.agents.principal import Principal
from app.core.exceptions import PermissionDeniedError
from app.core.integrations.outgoing import LARGEST_ID, Card, masked_data, plain
from app.core.integrations.questions import instructions
from app.models import Finding, FindingStatus, Scan, Severity, Target
from app.schemas.common import Schema
from app.services.agents import AgentServices
from app.services.providers.policy import PROVIDER_BRIDGE


READS = grants((Resource.FINDINGS, (Action.READ,)), (Resource.ENGAGEMENT, (Action.READ,)))
"""
The most a question may do, whatever the model was granted.
"""

MAX_ROUNDS = 12

MAX_ROWS = 40

ANSWER_NOW = 'Answer now with what you have; there is time for one more reply only.'

LONGEST_TEXT = 3_000


class FindingsSearch(Schema):
    search:    Optional[str] = Field(default=None, max_length=200, description='Words in the title, description, address or CVE id, for example a package name.')
    severity:  Optional[Severity] = None
    status:    Optional[FindingStatus] = None
    target_id: Optional[int] = Field(default=None, ge=1, le=LARGEST_ID)


class FindingRead(Schema):
    finding_id: int = Field(ge=1, le=LARGEST_ID)


class TargetsSearch(Schema):
    search: Optional[str] = Field(default=None, max_length=200, description='Part of the host name.')


class ScansSearch(Schema):
    target_id: Optional[int] = Field(default=None, ge=1, le=LARGEST_ID)


FUNCTIONS: Mapping[str, Tuple[type, Resource, str]] = {
    'findings_search': (FindingsSearch, Resource.FINDINGS, f'Search the findings, most severe first (at most {MAX_ROWS}). Each says its target and scan.'),
    'finding_read':    (FindingRead, Resource.FINDINGS, 'Read one finding: what it is, why it has its severity and how to fix it. Proof and evidence are left out.'),
    'targets_search':  (TargetsSearch, Resource.ENGAGEMENT, f'List the targets with the number of their findings (at most {MAX_ROWS}).'),
    'scans_search':    (ScansSearch, Resource.ENGAGEMENT, f'List the scans, newest first (at most {MAX_ROWS}).'),
}


def value_of(item: Any) -> Any:
    return getattr(item, 'value', item)


def place_of(finding: Finding) -> str:
    """
    Where a finding is: its address without scheme and query, or its
    target.
    """

    target = finding.target.identifier if finding.target is not None else ''
    address = finding.affected_url or ''

    if '://' not in address:
        return plain(address.partition('?')[0] or target)

    try:
        parts = urlsplit(address)

        return plain(f'{parts.hostname or ""}{f":{parts.port}" if parts.port else ""}{parts.path}' or target)

    except ValueError:
        return plain(target)


def finding_row(finding: Finding) -> Dict[str, Any]:
    return {
        'id':       finding.id,
        'title':    finding.report_text.title,
        'severity': value_of(finding.severity),
        'status':   value_of(finding.status),
        'target':   finding.target.identifier if finding.target is not None else None,
        'where':    place_of(finding),
        'scan_id':  finding.scan_id,
        'cve_id':   finding.cve_id,
        'cwe_id':   finding.cwe_id,
    }


class Asked:
    """
    The role of a turn that answers one question (the seam `Turn` calls).
    """

    toolkit = frozenset()

    max_rounds = MAX_ROUNDS

    def __init__(self, runtime: Any, kind: str, brief: str, question_id: int):
        self.runtime = runtime
        self.brief = brief
        self.text = instructions(kind)
        self.question_id = question_id
        self.specs: Sequence[ToolSpec] = tuple(ToolSpec(name, about, model.model_json_schema()) for name, (model, _resource, about) in FUNCTIONS.items())
        self.closing = 0
        self.rounds = 0
        self.turn: Optional[Any] = None

    def principal(self, principal: Principal) -> Principal:
        """
        The model's principal, lowered to reading.
        """

        return replace(principal, grants=principal.grants.intersection(READS).union(PROVIDER_BRIDGE), work=(('integration_question_id', self.question_id),))

    def takes(self, name: str) -> bool:
        return name in FUNCTIONS

    def missing(self) -> Optional[str]:
        return None

    def finished(self) -> bool:
        return False

    async def check_budget(self) -> Optional[str]:
        """
        Ask for the answer before the rounds run out.
        """

        self.rounds += 1

        return ANSWER_NOW if self.rounds == self.max_rounds else None

    async def waiting(self) -> bool:
        return False

    async def heard(self) -> List[str]:
        return []

    async def call(self, name: str, arguments: Optional[Dict[str, Any]], principal: Principal) -> Any:
        """
        Carry out one function and audit it.

        Raises:
            ValueError: It could not be, in words for the model.
        """

        model, resource, _about = FUNCTIONS[name]

        async with self.runtime.sessions() as session:
            outcome, code = 'error', 'invalid_value'

            try:
                principal.check(resource, Action.READ)
                result = await getattr(self, name)(session, model.model_validate(arguments or {}))
                outcome, code = 'ok', None

            except PermissionDeniedError as error:
                outcome, code = 'denied', error.code

                raise ValueError('The user did not let this model read that') from error

            except ValidationError as error:
                raise ValueError('; '.join(f'{".".join(str(part) for part in item["loc"])}: {item["msg"]}' for item in error.errors())[:500]) from error

            finally:
                await AgentServices(session, self.runtime.bus, self.runtime.agents).audit.record(
                    principal, name, outcome, resource=resource.value, action=Action.READ.value, error_code=code, refs=dict(principal.work),
                )

        return masked_data(result)

    async def findings_search(self, session: Any, wanted: FindingsSearch) -> List[Dict[str, Any]]:
        query = select(Finding).options(selectinload(Finding.target))

        for column, value in ((Finding.severity, wanted.severity), (Finding.status, wanted.status), (Finding.target_id, wanted.target_id)):
            if value is not None:
                query = query.where(column == value)

        if wanted.search:
            query = query.where(or_(*(func.lower(column).contains(wanted.search.lower(), autoescape=True) for column in (Finding.title, Finding.description, Finding.affected_url, Finding.cve_id))))

        found = list((await session.execute(query.where(Finding.is_duplicate.isnot(True)))).scalars())
        order = {severity: index for index, severity in enumerate(('critical', 'high', 'medium', 'low', 'info'))}

        return [finding_row(finding) for finding in sorted(found, key=lambda item: (order.get(value_of(item.severity), 9), -item.id))[:MAX_ROWS]]

    async def finding_read(self, session: Any, wanted: FindingRead) -> Dict[str, Any]:
        finding = await loaded(session, wanted.finding_id)

        if finding is None:
            raise ValueError(f'There is no finding {wanted.finding_id}')

        text = finding.report_text

        return {
            **finding_row(finding),
            'description':        (text.description or '')[:LONGEST_TEXT],
            'remediation':        (text.remediation or '')[:LONGEST_TEXT],
            'severity_rationale': (finding.severity_rationale or '')[:LONGEST_TEXT],
            'parameter':          finding.affected_parameter,
            'confidence':         finding.confidence,
            'cvss_score':         finding.cvss_score,
            'fix_by':             finding.remediation_due.isoformat() if finding.remediation_due else None,
        }

    async def targets_search(self, session: Any, wanted: TargetsSearch) -> List[Dict[str, Any]]:
        query = select(Target.id, Target.identifier, func.count(Finding.id)).outerjoin(Finding, Finding.target_id == Target.id).group_by(Target.id, Target.identifier).order_by(Target.identifier)

        if wanted.search:
            query = query.where(func.lower(Target.identifier).contains(wanted.search.lower(), autoescape=True))

        return [{'id': row[0], 'target': row[1], 'findings': row[2]} for row in (await session.execute(query.limit(MAX_ROWS))).all()]

    async def scans_search(self, session: Any, wanted: ScansSearch) -> List[Dict[str, Any]]:
        query = select(Scan, Target.identifier).join(Target, Target.id == Scan.target_id).order_by(Scan.id.desc())

        if wanted.target_id is not None:
            query = query.where(Scan.target_id == wanted.target_id)

        return [
            {
                'id':           scan.id,
                'target':       target,
                'status':       value_of(scan.status),
                'started_at':   scan.started_at.isoformat() if scan.started_at else None,
                'completed_at': scan.completed_at.isoformat() if scan.completed_at else None,
            }
            for scan, target in (await session.execute(query.limit(MAX_ROWS))).all()
        ]


async def loaded(session: Any, finding_id: int) -> Optional[Finding]:
    """
    A finding with its target.
    """

    return (await session.execute(select(Finding).options(selectinload(Finding.target)).where(Finding.id == finding_id))).scalar_one_or_none()


async def cards(session: Any, finding_ids: Sequence[int], base_url: Optional[str]) -> List[Card]:
    """
    The findings an answer names, those that exist.
    """

    found = []

    for finding_id in finding_ids:
        finding = await loaded(session, finding_id)

        if finding is not None:
            found.append(Card(
                finding_id = finding.id,
                title      = plain(finding.report_text.title),
                severity   = str(value_of(finding.severity)),
                where      = place_of(finding),
                scan_id    = finding.scan_id,
                url        = f'{base_url}/findings/{finding.id}' if base_url else None,
            ))

    return found
