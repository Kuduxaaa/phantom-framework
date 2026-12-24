"""
Review before a HAR export (`docs/guides/proxy/har.md`, "Review"): the
credentials the selected requests carry, found with the shared detector
in the URL, headers and bodies as stored, counted by kind and by part,
with the requests that hold them. At most `MAX_REVIEWED` requests are
read; the result says how many. Nothing is exported.
"""

from dataclasses import replace
from typing import Dict, List

from app.core.har.limits import EXPORT_PAGE
from app.core.redaction.spans import find_secrets
from app.models import ProxyFlow
from app.repositories import FlowFilter
from app.schemas.finding_transfer import ExportReview, ExportReviewItem
from app.services.har.export_service import HarExportService


MAX_REVIEWED = 5_000

MAX_BODY_CHARS = 65_536


def parts_of(flow: ProxyFlow) -> Dict[str, str]:
    def headers(pairs) -> str:
        return '\n'.join(f'{name}: {value}' for name, value in (pairs or []))

    def body(data) -> str:
        return (data or b'')[:MAX_BODY_CHARS].decode('utf-8', errors='ignore')

    return {
        'url':              flow.url,
        'request headers':  headers(flow.request_headers),
        'request body':     body(flow.request_body),
        'response headers': headers(flow.response_headers),
        'response body':    body(flow.response_body),
    }


class HarExportReview(HarExportService):
    """
    What a HAR export would carry.
    """

    async def review(self, criteria: FlowFilter) -> ExportReview:
        await self.proxy.workspace.get()

        criteria = await self.proxy.resolve(criteria)
        policy = (await self.settings.redaction()).export.mode
        total = await self.flows.count_matching(criteria)
        cursor = replace(criteria, before_id=None, after_id=None, oldest_first=True, limit=EXPORT_PAGE)
        by_kind: Dict[str, int] = {}
        by_field: Dict[str, int] = {}
        items: List[ExportReviewItem] = []
        found = 0
        read = 0

        while read < min(total, MAX_REVIEWED):
            flows = await self.flows.page_all(replace(cursor, limit=min(EXPORT_PAGE, MAX_REVIEWED - read)))

            if not flows:
                break

            for flow in flows:
                fields: List[str] = []
                kinds: List[str] = []

                for name, text in parts_of(flow).items():
                    spans = find_secrets(text) if text else []

                    if spans:
                        fields.append(name)
                        by_field[name] = by_field.get(name, 0) + len(spans)

                        for span in spans:
                            by_kind[span.kind] = by_kind.get(span.kind, 0) + 1
                            kinds.append(span.kind)

                if fields:
                    found += 1

                    if len(items) < 50:
                        items.append(ExportReviewItem(id=flow.id, title=f'{flow.method} {flow.host}{flow.path}'[:200], fields=fields, kinds=sorted(set(kinds))))

            read += len(flows)
            cursor = replace(cursor, after_id=flows[-1].id)

        return ExportReview(findings=total, with_secrets=found, by_kind=by_kind, by_field=by_field, items=items, policy=policy, checked=read)
