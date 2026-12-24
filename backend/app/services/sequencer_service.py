"""
Randomness analysis of tokens given or read from history
(`docs/guides/sequencer.md`).

Tokens read from history are taken from the workspace's flows only, and only
the statistics leave this service: the report never carries a token, so
an agent may analyse session cookies it is not allowed to read.
"""

import re

from dataclasses import asdict
from http.cookies import SimpleCookie
from typing import List, Optional, Tuple

from sqlalchemy import select

from app.core.agents.context import require
from app.core.agents.permissions import Action, Resource
from app.core.exceptions import InvalidValueError
from app.core.sequencer import analyze
from app.models import ProxyFlow
from app.repositories.proxy_flow import FlowFilter, filter_conditions
from app.runtime.flows import body_content
from app.schemas.sequencer import SequencerRead, SequencerRequest, SequencerSource
from app.services.base import BaseService
from app.services.workspace_service import WorkspaceService


MAX_BODY = 1024 * 1024


def cookie_values(headers: List[Tuple[str, str]], name: str) -> List[str]:
    """
    Values a response sets for one cookie.
    """

    found = []

    for header, value in headers:
        if header.lower() != 'set-cookie':
            continue

        jar = SimpleCookie()

        try:
            jar.load(value)

        except Exception:
            continue

        if name in jar and jar[name].value:
            found.append(jar[name].value)

    return found


def header_values(headers: List[Tuple[str, str]], name: str) -> List[str]:
    return [value for header, value in headers if header.lower() == name.lower() and value]


class SequencerService(BaseService):
    """
    Analyse token samples.
    """

    def __init__(self, session, bus):
        super().__init__(session, bus)

        self.workspace = WorkspaceService(session, bus)

    async def analyze(self, payload: SequencerRequest) -> SequencerRead:
        """
        Analyse tokens given directly or read from the workspace's history.

        Raises:
            PermissionDeniedError: An agent reading history without
                `http_evidence.read`.
            InvalidValueError: An invalid pattern.
        """

        await self.workspace.get()

        flows_read: Optional[int] = None

        if payload.source is not None:
            require(Resource.HTTP_EVIDENCE, Action.READ)
            tokens, flows_read = await self.extract(payload.source)

        else:
            tokens = payload.samples or []

        report = asdict(analyze(tokens))

        return SequencerRead.model_validate({**report, 'flows_read': flows_read})

    async def extract(self, source: SequencerSource) -> Tuple[List[str], int]:
        """
        Tokens from the workspace's flows, newest first.

        Returns:
            The tokens, and how many flows were read.
        """

        pattern = None

        if source.kind == 'body':
            try:
                pattern = re.compile(source.pattern or '')

            except re.error as error:
                raise InvalidValueError(f'The pattern is not valid: {error}', details={'field': 'source.pattern'}) from error

        criteria = FlowFilter(search=source.search, ids=source.flow_ids, limit=source.limit)
        query = select(ProxyFlow).where(*filter_conditions(criteria)).order_by(ProxyFlow.id.desc()).limit(source.limit)
        flows = (await self.session.execute(query)).scalars().all()
        tokens: List[str] = []

        for flow in flows:
            headers = [(str(pair[0]), str(pair[1])) for pair in flow.response_headers or []]

            if source.kind == 'cookie':
                tokens += cookie_values(headers, source.name or '')

            elif source.kind == 'header':
                tokens += header_values(headers, source.name or '')

            else:
                content = body_content(flow, 'response', decoded=True)

                if content is None:
                    continue

                text = content.data[:MAX_BODY].decode('utf-8', errors='replace')

                for match in pattern.finditer(text):
                    tokens.append(match.group(1) if match.groups() else match.group(0))

        return tokens[:source.limit], len(flows)
