"""
Proxy flow queries.
"""

import json
import re

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

from sqlalchemy import ColumnElement, and_, delete, func, insert, or_, select, update
from sqlalchemy.orm import load_only, raiseload

from app.core.access.credentials import carries_credentials
from app.core.scope import ScopePolicy
from app.core.scope_patterns import netloc
from app.models import AnnotationKind, ProxyFlow
from app.models.proxy_flow import FlowSource
from app.repositories.annotation import AnnotationRepository
from app.repositories.flow_blobs import prune_orphans, stage_bodies
from app.repositories.flow_retention import evidence_flow
from app.repositories.base import BaseRepository
from app.repositories.flow_match import FlowMatch, match_conditions


WITHOUT_BODIES = (raiseload(ProxyFlow.request_blob), raiseload(ProxyFlow.response_blob))
"""
Loads flows without their bodies, which may be megabytes each. Reading a
stored body of such a flow raises.
"""

SIGN_OUT_PATH = re.compile(r'(log|sign)[-_]?(out|off)', re.I)

SORT_KEYS: Dict[str, Any] = {
    'method':   ProxyFlow.method,
    'host':     ProxyFlow.host,
    'status':   func.coalesce(ProxyFlow.status_code, 0),
    'size':     func.coalesce(ProxyFlow.response_size, 0),
    'duration': func.coalesce(ProxyFlow.duration_ms, 0),
}
"""
Columns history can be sorted by besides the id (capture order). Missing
status codes, sizes and durations sort as 0, as the interface shows them.
"""

API_READ = 200

PAGES_READ = 2000
"""
Captured pages looked at to find the ones a site has.
"""

TEXT_KEYS = frozenset({'method', 'host'})


def sorted_after(key: str, descending: bool, value: str, before_id: int) -> ColumnElement:
    """
    The keyset condition of the page after a row whose sort column holds
    `value` and whose id is `before_id`.

    Raises:
        ValueError: `value` is not a number for a numeric column.
    """

    column = SORT_KEYS[key]
    typed: Any = value if key in TEXT_KEYS else int(value)

    if descending:
        return or_(column < typed, and_(column == typed, ProxyFlow.id < before_id))

    return or_(column > typed, and_(column == typed, ProxyFlow.id > before_id))


@dataclass
class FlowFilter(FlowMatch):
    """
    Criteria for listing HTTP history: the request's own filters
    (inherited from `FlowMatch`), a saved view, and the cursor.

    Attributes:
        before_id: Return flows older than this id (cursor pagination).
        after_id: Return flows newer than this id (cursor of an
            oldest-first walk).
        oldest_first: Order by ascending id instead of newest first.
        sort: Order by this column instead of the id (`SORT_KEYS`); ties
            are broken by id in the same direction.
        descending: Direction of `sort`.
        sort_value: With `before_id`, the cursor of a sorted page: the
            sort column's value of the last row already shown.
        view_id: Saved view whose query must also hold.
        limit: Page size.
        ids: Only these flows (an explicit selection, e.g. for export).
        views: Resolved saved-view criteria; each must hold as well. Filled
            by the service from `view_id`.
    """

    before_id:    Optional[int] = None
    after_id:     Optional[int] = None
    oldest_first: bool = False
    sort:         str = 'id'
    descending:   bool = True
    sort_value:   Optional[str] = None
    view_id:      Optional[int] = None
    limit:        int = 200
    ids:          Sequence[int] = ()
    views:        List[FlowMatch] = field(default_factory=list)


def filter_conditions(criteria: FlowFilter) -> List[ColumnElement]:
    """
    Every condition of a history filter except the cursor.

    Args:
        criteria: Filter criteria.

    Returns:
        Conditions on `ProxyFlow`, combined with AND by the caller.
    """

    conditions: List[ColumnElement] = []

    if criteria.ids:
        conditions.append(ProxyFlow.id.in_(sorted(set(criteria.ids))))

    for match in (criteria, *criteria.views):
        conditions.extend(match_conditions(match))

    return conditions


class ProxyFlowRepository(BaseRepository[ProxyFlow]):
    """
    Data access for captured HTTP flows.
    """

    model = ProxyFlow

    async def captured_on(self, hosts: Optional[Set[str]] = None) -> List[ProxyFlow]:
        """
        Every flow, or those of some hosts, oldest first, without bodies.
        """

        conditions = [] if hosts is None else [ProxyFlow.host.in_(sorted(hosts))]

        return await self.all(select(ProxyFlow).where(*conditions).order_by(ProxyFlow.id).options(*WITHOUT_BODIES))

    async def page_all(self, criteria: FlowFilter, bodies: bool = True) -> List[ProxyFlow]:
        """
        Page through a workspace's HTTP history, newest first (or oldest
        first with `oldest_first`).

        Every filter, including tags, bookmarks and saved views, is a
        condition of the same keyset query, so pages stay exact whatever
        the filters select.

        Args:
            criteria: Filter and pagination criteria.
            bodies: Load the bodies too; a list of flows does not need them.

        Returns:
            One page of flows.
        """

        options = () if bodies else WITHOUT_BODIES

        if criteria.sort in SORT_KEYS:
            column = SORT_KEYS[criteria.sort]
            query = (
                select(ProxyFlow)
                .options(*options)
                .where(*filter_conditions(criteria))
                .order_by(*((column.desc(), ProxyFlow.id.desc()) if criteria.descending else (column.asc(), ProxyFlow.id.asc())))
                .limit(criteria.limit)
            )

            if criteria.before_id is not None and criteria.sort_value is not None:
                query = query.where(sorted_after(criteria.sort, criteria.descending, criteria.sort_value, criteria.before_id))

            return await self.all(query)

        ascending = criteria.oldest_first or not criteria.descending
        query = (
            select(ProxyFlow)
            .options(*options)
            .where(*filter_conditions(criteria))
            .order_by(ProxyFlow.id.asc() if ascending else ProxyFlow.id.desc())
            .limit(criteria.limit)
        )

        if criteria.before_id is not None:
            query = query.where(ProxyFlow.id > criteria.before_id if ascending else ProxyFlow.id < criteria.before_id)

        if criteria.after_id is not None:
            query = query.where(ProxyFlow.id > criteria.after_id)

        return await self.all(query)

    async def count_matching(self, criteria: FlowFilter) -> int:
        """
        Count the flows a history filter selects, ignoring the cursor and
        the page size.

        Args:
            criteria: Filter criteria.

        Returns:
            Number of matching flows.
        """

        return await self.count(*filter_conditions(criteria))

    async def insert_many(self, rows: List[Dict[str, Any]]) -> None:
        """
        Insert many flows in one statement, without loading them back.

        Args:
            rows: Column values per flow; every row has the same keys.
        """

        if rows:
            await self.session.execute(insert(ProxyFlow), await stage_bodies(self.session, rows))

    async def insert_one(self, values: Dict[str, Any]) -> int:
        """
        Insert one flow without loading it back.

        Args:
            values: Column values.

        Returns:
            The new flow id.
        """

        staged = (await stage_bodies(self.session, [values]))[0]

        return int(await self.session.scalar(insert(ProxyFlow).values(**staged).returning(ProxyFlow.id)))

    async def all_hosts(self) -> List[tuple]:
        """
        List distinct hosts seen in a workspace's history with request counts.

        Returns:
            Tuples of (host, in_scope, count) ordered by count descending.
        """

        query = (
            select(ProxyFlow.host, ProxyFlow.in_scope, func.count(ProxyFlow.id))
            .group_by(ProxyFlow.host, ProxyFlow.in_scope)
            .order_by(func.count(ProxyFlow.id).desc())
        )

        result = await self.session.execute(query)

        return [tuple(row) for row in result.all()]

    async def scan_requests(self, place: str, since: datetime, until: Optional[datetime], limit: int, *, flow_ids: Optional[Sequence[int]] = None) -> List[ProxyFlow]:
        """
        Recorded scan requests to a page and to what is below it, the
        newest `limit`, oldest first.

        Args:
            place: Host, with its port unless it is the usual one, and path:
                `shop.test/cart`. http and https are one place.
            since: Written at or after.
            until: Written at or before; None for no end.
            limit: Most requests to return.
            flow_ids: Exact membership when available, including an empty history.
        """

        if flow_ids is not None and not flow_ids:
            return []

        parts = urlsplit(f'//{place}')
        path = parts.path.rstrip('/')
        conditions = [
            ProxyFlow.source == FlowSource.SCAN,
            ProxyFlow.host == (parts.hostname or ''),
            ProxyFlow.port == parts.port if parts.port else ProxyFlow.port.in_((80, 443)),
        ]

        if flow_ids is not None:
            conditions.append(ProxyFlow.id.in_(flow_ids))
        else:
            conditions.append(ProxyFlow.created_at >= since)
            if until is not None:
                conditions.append(ProxyFlow.created_at <= until)

        if path:
            conditions.append(or_(ProxyFlow.path == path, ProxyFlow.path.startswith(f'{path}/', autoescape=True)))

        # A page listing needs neither headers nor the two select-in body blobs.
        query = select(ProxyFlow).options(
            raiseload('*'),
            load_only(ProxyFlow.id, ProxyFlow.created_at, ProxyFlow.method, ProxyFlow.scheme,
                      ProxyFlow.host, ProxyFlow.port, ProxyFlow.path, ProxyFlow.query,
                      ProxyFlow.status_code, ProxyFlow.duration_ms, ProxyFlow.response_size),
        )
        found = await self.session.execute(query.where(*conditions).order_by(ProxyFlow.id.desc()).limit(limit))

        return list(found.scalars())[::-1]

    async def pages_of(self, url: str, limit: int) -> List[str]:
        """
        Pages of a site the user has opened: captured or imported GET
        requests answered with a page, newest first, one for every path and
        set of parameters.

        Args:
            url: Any address of the site.
            limit: Most pages to return.
        """

        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)

        result = await self.session.execute(
            select(ProxyFlow.path, ProxyFlow.query)
            .where(
                ProxyFlow.source.in_((FlowSource.PROXY, FlowSource.IMPORT)),
                ProxyFlow.method == 'GET',
                ProxyFlow.scheme == parts.scheme,
                ProxyFlow.host == (parts.hostname or ''),
                ProxyFlow.port == port,
                ProxyFlow.status_code.between(200, 299),
                ProxyFlow.mime_type.contains('html'),
            )
            .order_by(ProxyFlow.id.desc())
            .limit(PAGES_READ)
        )

        shapes: Set[Tuple[str, ...]] = set()
        pages: List[str] = []

        for path, query in result.all():
            shape = (path, *sorted({name for name, _ in parse_qsl(query or '', keep_blank_values=True)}))

            if shape in shapes or len(pages) >= limit:
                continue

            shapes.add(shape)
            pages.append(f'{parts.scheme}://{parts.netloc}{path}' + (f'?{query}' if query else ''))

        return pages

    async def signed_in_api_of(self, url: str, limit: int) -> List[str]:
        """
        Addresses of a site's API that answered a signed-in GET with JSON,
        newest first, one for every path. What a page shows may be the
        same for everybody; these answers depend on who is asking.

        Args:
            url: Any address of the site.
            limit: Most addresses to return.
        """

        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)

        result = await self.session.execute(
            select(ProxyFlow.path, ProxyFlow.query, ProxyFlow.request_headers)
            .where(
                ProxyFlow.source.in_((FlowSource.PROXY, FlowSource.IMPORT)),
                ProxyFlow.method == 'GET',
                ProxyFlow.scheme == parts.scheme,
                ProxyFlow.host == (parts.hostname or ''),
                ProxyFlow.port == port,
                ProxyFlow.status_code.between(200, 299),
                ProxyFlow.mime_type.contains('json'),
            )
            .order_by(ProxyFlow.id.desc())
            .limit(API_READ)
        )

        found: Dict[str, str] = {}

        for path, query, headers in result.all():
            if len(found) < limit and path not in found and not SIGN_OUT_PATH.search(path) and carries_credentials([tuple(pair) for pair in headers or []]):
                found[path] = f'{parts.scheme}://{parts.netloc}{path}' + (f'?{query}' if query else '')

        return list(found.values())

    async def json_requests_of(self, url: str, limit: int) -> List[Dict[str, Any]]:
        """
        Requests of a site the user sent with a JSON body: captured or
        imported POST, PUT or PATCH requests whose body is a flat JSON
        object, newest first, one for every path and set of fields. The
        signature stage fuzzes each field, so a scan also exercises the
        application's JSON API, not only its query parameters and forms.

        Args:
            url: Any address of the site.
            limit: Most requests to return.
        """

        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)

        result = await self.session.execute(
            select(ProxyFlow)
            .where(
                ProxyFlow.source.in_((FlowSource.PROXY, FlowSource.IMPORT)),
                ProxyFlow.method.in_(('POST', 'PUT', 'PATCH')),
                ProxyFlow.scheme == parts.scheme,
                ProxyFlow.host == (parts.hostname or ''),
                ProxyFlow.port == port,
            )
            .order_by(ProxyFlow.id.desc())
            .limit(PAGES_READ)
        )

        shapes: Set[Tuple[str, ...]] = set()
        points: List[Dict[str, Any]] = []

        for flow in result.scalars():
            content_type = next((value for name, value in flow.request_headers or [] if name.lower() == 'content-type'), '')

            if 'json' not in content_type.lower():
                continue

            raw = flow.request_body

            if not raw:
                continue

            try:
                body = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                continue

            if not isinstance(body, dict) or not body:
                continue

            shape = (flow.method, flow.path, *sorted(body.keys()))

            if shape in shapes or len(points) >= limit:
                continue

            shapes.add(shape)
            points.append({'method': flow.method, 'path': flow.path, 'body': body})

        return points

    async def xml_requests_of(self, url: str, limit: int) -> List[Dict[str, Any]]:
        """
        Requests of a site the user sent with an XML body: captured or
        imported POST, PUT or PATCH requests whose content type is XML and
        whose body opens with an element, newest first, one for every path.
        The XXE stage resends each with a declared entity, so a scan reaches
        an application's XML endpoints, not only its query parameters and
        forms.

        Args:
            url: Any address of the site.
            limit: Most requests to return.
        """

        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)

        result = await self.session.execute(
            select(ProxyFlow)
            .where(
                ProxyFlow.source.in_((FlowSource.PROXY, FlowSource.IMPORT)),
                ProxyFlow.method.in_(('POST', 'PUT', 'PATCH')),
                ProxyFlow.scheme == parts.scheme,
                ProxyFlow.host == (parts.hostname or ''),
                ProxyFlow.port == port,
            )
            .order_by(ProxyFlow.id.desc())
            .limit(PAGES_READ)
        )

        seen: Set[str] = set()
        points: List[Dict[str, Any]] = []

        for flow in result.scalars():
            content_type = next((value for name, value in flow.request_headers or [] if name.lower() == 'content-type'), '')
            raw = flow.request_body

            if 'xml' not in content_type.lower() or not raw:
                continue

            try:
                text = raw.decode() if isinstance(raw, (bytes, bytearray)) else str(raw)
            except (ValueError, UnicodeDecodeError):
                continue

            if '<' not in text or flow.path in seen or len(points) >= limit:
                continue

            seen.add(flow.path)
            points.append({'method': flow.method, 'path': flow.path, 'body': text})

        return points

    async def distinct_origins(self) -> List[Tuple[str, int]]:
        """
        Every host and port seen in a workspace's history.

        Returns:
            Distinct (host, port).
        """

        result = await self.session.execute(
            select(ProxyFlow.host, ProxyFlow.port).distinct()
        )

        return [(host, port) for host, port in result.all()]

    async def set_in_scope(self, hosts: List[str], in_scope: bool, port: Optional[int] = None) -> int:
        """
        Set the in-scope flag of every flow to the given hosts.

        Only rows whose flag differs are written. Hosts are sent in chunks
        to stay below the database parameter limit.

        Args:
            hosts: Hosts to update.
            in_scope: New flag.
            port: Only flows to this port; None for any.

        Returns:
            Number of flows changed.
        """

        changed = 0

        for start in range(0, len(hosts), 500):
            result = await self.session.execute(
                update(ProxyFlow)
                .where(
                    ProxyFlow.host.in_(hosts[start:start + 500]),
                    *([ProxyFlow.port == port] if port is not None else []),
                    ProxyFlow.in_scope.is_not(in_scope),
                )
                .values(in_scope=in_scope)
                .execution_options(synchronize_session=False)
            )
            changed += int(result.rowcount or 0)

        return changed

    async def rescope_paths(self, hosts: List[str], scope: ScopePolicy) -> int:
        """
        Re-flag the flows to some hosts by their whole address.

        Args:
            hosts: Hosts a URL rule names.
            scope: The scope to judge them by.

        Returns:
            Number of flows changed.
        """

        rows = await self.session.execute(
            select(ProxyFlow.id, ProxyFlow.method, ProxyFlow.scheme, ProxyFlow.host, ProxyFlow.port, ProxyFlow.path, ProxyFlow.in_scope).where(ProxyFlow.host.in_(hosts))
        )
        moved: Dict[bool, List[int]] = {True: [], False: []}

        for flow_id, method, scheme, host, port, path, before in rows.all():
            covered = scope.covers_exchange(method, f'{scheme}://{netloc(scheme, host, port)}{path or "/"}')

            if covered != before:
                moved[covered].append(flow_id)

        for covered, ids in moved.items():
            for start in range(0, len(ids), 500):
                await self.session.execute(
                    update(ProxyFlow).where(ProxyFlow.id.in_(ids[start:start + 500])).values(in_scope=covered).execution_options(synchronize_session=False)
                )

        return len(moved[True]) + len(moved[False])

    async def clear_workspace(self) -> Tuple[int, int]:
        """
        Delete a workspace's HTTP history and its annotations, except the
        flows linked to a finding as evidence.

        Returns:
            Number of deleted flows and number of flows kept as evidence.
        """

        doomed = [~evidence_flow()]

        await AnnotationRepository(self.session).forget(AnnotationKind.FLOW, select(ProxyFlow.id).where(*doomed))

        result = await self.session.execute(
            delete(ProxyFlow).where(*doomed).execution_options(synchronize_session=False)
        )

        await prune_orphans(self.session)

        kept = (await self.session.execute(select(func.count()).select_from(ProxyFlow))).scalar_one()

        return int(result.rowcount or 0), int(kept)
