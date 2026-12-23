"""
Reading attack results and saving one to history.

Pages are keyset pages over `(sort column, index)`; the cursor is
`<value>:<index>` of the last row and is opaque to clients. Saving a
result writes it to history as a flow with `source = intruder`, on
demand only, so an attack never floods the history.
"""

from dataclasses import replace
from typing import Optional, Tuple
from urllib.parse import urlsplit

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.exceptions import InvalidStateError, InvalidValueError, NotFoundError
from app.models import AttackResult, FlowSource, ProxyFlow
from app.repositories import AttackResultRepository, ProxyFlowRepository, ResultFilter
from app.runtime.flows import detail, summary
from app.runtime.intruder import IntruderRuntime
from app.schemas.intruder import ResultDetail, ResultPage
from app.schemas.proxy import FlowDetail
from app.services.intruder.attack_service import AttackService
from app.services.intruder.views import result_detail, result_summary


def parse_cursor(cursor: Optional[str]) -> Optional[Tuple[int, int]]:
    """
    Decode a page cursor.

    Raises:
        InvalidValueError: The cursor is malformed.
    """

    if not cursor:
        return None

    value, _colon, index = cursor.partition(':')

    try:
        return int(value), int(index)

    except ValueError as error:
        raise InvalidValueError('Invalid results cursor', details={'after': cursor}) from error


class AttackResultService(AttackService):
    """
    Result pages, single results and saving to history.
    """

    def __init__(self, session: AsyncSession, bus: EventBus, runtime: IntruderRuntime):
        super().__init__(session, bus, runtime)

        self.results = AttackResultRepository(session)

    async def page(self, vault_id: int, attack_id: int, criteria: ResultFilter, cursor: Optional[str] = None) -> ResultPage:
        """
        One page of an attack's results.

        Args:
            vault_id: Owning vault.
            attack_id: Attack primary key.
            criteria: Filters, sort and page size.
            cursor: `next_cursor` of the previous page.

        Returns:
            ResultPage.
        """

        await self.owned(vault_id, attack_id)

        baseline = await self.results.baseline(attack_id)
        length = baseline.response_size if baseline is not None else None
        criteria = replace(criteria, after=parse_cursor(cursor), baseline_length=length)
        rows = await self.results.page(attack_id, criteria)
        more = len(rows) == criteria.limit
        last = rows[-1] if rows else None

        return ResultPage(
            attack_id   = attack_id,
            items       = [result_summary(row) for row in rows],
            original    = result_summary(baseline) if baseline is not None else None,
            next_cursor = f'{self.results.sort_value(last, criteria)}:{last.idx}' if more and last else None,
        )

    async def original(self, vault_id: int, attack_id: int) -> ResultDetail:
        """
        The baseline ("Original") result with its request and response.

        Raises:
            NotFoundError: The attack has no baseline (every position was
                an empty insertion point, or it predates baselines).
        """

        await self.owned(vault_id, attack_id)

        baseline = await self.results.baseline(attack_id)

        if baseline is None:
            raise NotFoundError(f'Baseline of attack {attack_id}', 'original')

        return result_detail(baseline)

    async def row(self, vault_id: int, attack_id: int, index: int) -> AttackResult:
        """
        One stored result.

        Raises:
            NotFoundError: The attack or the result does not exist.
        """

        await self.owned(vault_id, attack_id)

        result = await self.results.by_index(attack_id, index)

        if result is None:
            raise NotFoundError(f'Result of attack {attack_id}', index)

        return result

    async def detail(self, vault_id: int, attack_id: int, index: int) -> ResultDetail:
        """
        One result with its request and response.
        """

        return result_detail(await self.row(vault_id, attack_id, index))

    async def save(self, vault_id: int, attack_id: int, index: int) -> FlowDetail:
        """
        Save a result to history as a flow (`source = intruder`).

        Raises:
            InvalidStateError: The request was never sent.
        """

        result = await self.row(vault_id, attack_id, index)
        vault = await self.vaults.get(vault_id)

        if not result.sent:
            raise InvalidStateError('This request was not sent, so there is no exchange to save', details={'index': index})

        url = urlsplit(result.url)
        host = (url.hostname or '').lower()

        flow = await ProxyFlowRepository(self.session).add(ProxyFlow(
            vault_id           = vault_id,
            source             = FlowSource.INTRUDER,
            method             = result.method,
            scheme             = url.scheme,
            host               = host[:255],
            port               = url.port or (443 if url.scheme == 'https' else 80),
            path               = url.path or '/',
            query              = url.query or None,
            http_version       = 'HTTP/1.1',
            request_headers    = [list(pair) for pair in result.request_headers or []],
            request_body       = result.request_body,
            request_size       = result.request_size,
            request_truncated  = result.request_truncated,
            status_code        = result.status_code or None,
            response_headers   = [list(pair) for pair in result.response_headers or []],
            response_body      = result.response_body,
            response_size      = result.response_size,
            response_truncated = result.response_truncated,
            mime_type          = result.mime_type,
            duration_ms        = result.duration_ms,
            in_scope           = vault.scope.covers_host(result.url),
            error              = result.error,
        ))

        await self.commit()
        await self.announce('proxy.flow', summary(flow).model_dump(mode='json'), vault_id=vault_id)

        return detail(flow)
