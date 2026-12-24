"""
Which flows of a history match a set of criteria, as SQL conditions.

One `FlowMatch` is the filter bar of the history: request filters and the
query of a saved view both become one, and every match the history is
asked for must hold (AND). Inside a field, values are alternatives (any
of the methods, hosts, status classes or tags).
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Sequence

from sqlalchemy import ColumnElement, String, and_, case, cast, exists, func, or_, select

from app.core.proxy.search_terms import SearchTerms, parse_search
from app.repositories.bytes_match import contains_bytes
from app.models import Annotation, AnnotationKind, ProxyFlow, annotation_tags
from app.models.flow_blob import FlowBlob
from app.models.proxy_flow import FlowSource


@dataclass
class FlowMatch:
    """
    Criteria a flow must meet.

    Attributes:
        in_scope: Only in-scope (True) or out-of-scope (False) flows.
        hosts: Any of these exact hosts.
        methods: Any of these HTTP methods.
        status_classes: Any of these status families, e.g. 4 for 4xx.
        search: A history search: words and operators such as `status:`
            (`app.core.proxy.search_terms`).
        tag_ids: Flows carrying any of these tags.
        bookmarked: Only bookmarked (True) or not bookmarked (False) flows.
        kind: Only flows of this kind ('http' or 'websocket').
    """

    in_scope:       Optional[bool] = None
    hosts:          Sequence[str] = ()
    methods:        Sequence[str] = ()
    status_classes: Sequence[int] = ()
    search:         Optional[str] = None
    tag_ids:        Sequence[int] = ()
    bookmarked:     Optional[bool] = None
    kind:           Optional[str] = None


def flow_annotation() -> ColumnElement:
    """
    Join condition from an annotation to the flow of the outer query.
    """

    return and_(Annotation.object_kind == AnnotationKind.FLOW, Annotation.object_id == ProxyFlow.id)


def status_condition(classes: Sequence[int]) -> ColumnElement:
    """
    Any of several status families.
    """

    return or_(*[
        and_(ProxyFlow.status_code >= family * 100, ProxyFlow.status_code < family * 100 + 100)
        for family in sorted(set(classes))
    ])


def tag_condition(tag_ids: Sequence[int]) -> ColumnElement:
    """
    The flow's annotation carries any of the tags.
    """

    linked = (
        select(annotation_tags.c.annotation_id)
        .join(Annotation, Annotation.id == annotation_tags.c.annotation_id)
        .where(flow_annotation(), annotation_tags.c.tag_id.in_(sorted(set(tag_ids))))
    )

    return exists(linked)


def bookmark_condition(bookmarked: bool) -> ColumnElement:
    """
    The flow is (or is not) bookmarked.
    """

    starred = exists(select(Annotation.id).where(flow_annotation(), Annotation.bookmarked.is_(True)))

    return starred if bookmarked else ~starred


def naive_utc(moment: datetime) -> datetime:
    """
    A bound as the naive UTC time the database stores.
    """

    return moment.astimezone(timezone.utc).replace(tzinfo=None)


def holds(column: ColumnElement, text: str) -> ColumnElement:
    """
    The column contains the lower-case text, whatever its case; `%` and
    `_` are ordinary characters.
    """

    return func.lower(column).contains(text, autoescape=True)


def search_conditions(terms: SearchTerms) -> List[ColumnElement]:
    """
    Conditions of a parsed history search (`app.core.proxy.search_terms`).
    """

    conditions: List[ColumnElement] = []

    if terms.text:
        text = terms.text.lower()
        target = ProxyFlow.path + case((ProxyFlow.query.is_(None), ''), else_='?' + ProxyFlow.query)

        places = [
            holds(ProxyFlow.host + target, text),
            holds(ProxyFlow.host + ':' + cast(ProxyFlow.port, String) + target, text),
        ]

        if terms.text.isascii() and terms.text.isdigit() and len(terms.text) <= 5:
            places += [ProxyFlow.port == int(terms.text), ProxyFlow.status_code == int(terms.text)]

        conditions.append(or_(*places))

    if terms.status:
        conditions.append(ProxyFlow.status_code == terms.status)

    if terms.family:
        conditions.append(status_condition([terms.family]))

    if terms.port is not None:
        conditions.append(ProxyFlow.port == terms.port)

    if terms.method:
        conditions.append(func.upper(ProxyFlow.method) == terms.method)

    if terms.host:
        conditions.append(holds(ProxyFlow.host, terms.host))

    if terms.path:
        conditions.append(holds(ProxyFlow.path, terms.path))

    if terms.mime:
        conditions.append(holds(ProxyFlow.mime_type, terms.mime))

    if terms.body:
        needle = terms.body.encode('utf-8')

        holding = select(FlowBlob.sha256).where(contains_bytes(FlowBlob.data, needle))

        conditions.append(or_(ProxyFlow.request_sha.in_(holding), ProxyFlow.response_sha.in_(holding)))

    if terms.source:
        conditions.append(ProxyFlow.source == FlowSource(terms.source))

    if terms.label == 'none':
        conditions.append(ProxyFlow.session_label.is_(None))

    elif terms.label:
        conditions.append(func.lower(ProxyFlow.session_label) == terms.label)

    if terms.since:
        conditions.append(ProxyFlow.created_at >= naive_utc(terms.since))

    if terms.until:
        conditions.append(ProxyFlow.created_at < naive_utc(terms.until))

    return conditions


def match_conditions(match: FlowMatch) -> List[ColumnElement]:
    """
    SQL conditions of one set of criteria, combined with AND by the caller.

    Args:
        match: Criteria.

    Returns:
        Conditions on `ProxyFlow`; empty when the criteria are empty.
    """

    conditions: List[ColumnElement] = []

    if match.in_scope is not None:
        conditions.append(ProxyFlow.in_scope.is_(match.in_scope))

    if match.hosts:
        conditions.append(ProxyFlow.host.in_(sorted({host.lower() for host in match.hosts})))

    if match.methods:
        conditions.append(ProxyFlow.method.in_(sorted({method.upper() for method in match.methods})))

    if match.status_classes:
        conditions.append(status_condition(match.status_classes))

    if match.search:
        conditions += search_conditions(parse_search(match.search))

    if match.tag_ids:
        conditions.append(tag_condition(match.tag_ids))

    if match.bookmarked is not None:
        conditions.append(bookmark_condition(match.bookmarked))

    if match.kind is not None:
        conditions.append(ProxyFlow.kind == match.kind)

    return conditions
