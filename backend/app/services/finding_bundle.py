"""
Evidence bundles (`docs/guides/findings.md`, "Evidence bundle"): one
finding with its evidence as a ZIP for a report, a handover or an audit.

- `finding.json`: the finding's fields as the finding export writes them;
- `evidence.har`: the requests linked to it, oldest first;
- `captions.json`: each linked request's caption, who linked it, when,
  and the SHA-256 recorded at linking with whether it still matches;
- `files.json`: the workspace files attached to it (name, type, size,
  SHA-256), listed without their contents;
- `manifest.json`: the format, time, Phantom version, whether secrets
  were masked, and the SHA-256 of every other file in the bundle.

The export redaction policy decides whether credentials are masked, as
for any other export. Nothing is copied into the workspace.
"""

import hashlib
import io
import json
import zipfile

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import select

from app.config import settings
from app.core.redaction import redact_text
from app.models import ResearchFile
from app.repositories import FileAttachmentRepository
from app.repositories.proxy_flow import FlowFilter
from app.services.finding_requests import FindingRequestService
from app.services.finding_transfer import FindingTransferService, masked, record
from app.services.har.exchange import HarOptions
from app.services.har.export_service import HarExportService


FORMAT = 'phantom-evidence-bundle/1'

MAX_REQUESTS = 500


@dataclass
class Bundle:
    filename: str
    data:     bytes
    redacted: bool
    requests: int


def dumped(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str).encode('utf-8')


class FindingBundleService(FindingTransferService):
    """
    Build a finding's evidence bundle.
    """

    async def bundle(self, finding_id: int, reveal: Optional[bool]) -> Bundle:
        """
        The ZIP of one finding and its evidence.

        Raises:
            NotFoundError: No such finding in the workspace.
            ConflictError: The export policy asks and no choice was given.
            PermissionDeniedError: `reveal=true` while the policy redacts.
        """

        redact = await self.redacts(reveal)
        finding = await self.get(finding_id)
        row = record(finding)
        requests = FindingRequestService(self.session, self.bus)
        links = (await requests.requests(finding_id))[:MAX_REQUESTS]
        flow_ids = [link.flow_id for link in links]
        har = await HarExportService(self.session, self.bus).document(FlowFilter(ids=flow_ids, limit=max(len(flow_ids), 1)), HarOptions(redact=redact)) if flow_ids else {'log': {'entries': []}}

        captions: List[Dict[str, Any]] = [
            {
                'flow_id':   link.flow_id,
                'caption':   (redact_text(link.note) if redact and link.note else link.note),
                'method':    link.method,
                'url':       redact_text(link.url) if redact else link.url,
                'status':    link.status_code,
                'linked_by': link.actor,
                'linked_at': link.linked_at,
                'sha256':    link.sha256,
                'intact':    link.intact,
            }
            for link in links
        ]

        attachments = await FileAttachmentRepository(self.session).of_object('finding', finding_id)
        ids = [item.file_id for item in attachments if item.file_id is not None]
        files = (await self.session.execute(select(ResearchFile).where(ResearchFile.id.in_(ids)))).scalars().all() if ids else []
        listed = [{'name': item.name, 'mime': item.mime, 'size': item.size, 'sha256': item.sha256} for item in files]

        parts = {
            'finding.json':  dumped(masked(row) if redact else row),
            'evidence.har':  dumped(har),
            'captions.json': dumped(captions),
            'files.json':    dumped(listed),
        }
        manifest = {
            'format':      FORMAT,
            'exported_at': datetime.now(timezone.utc).isoformat(),
            'app_version': settings.VERSION,
            'finding_id':  finding_id,
            'redacted':    redact,
            'requests':    len(flow_ids),
            'files':       {name: hashlib.sha256(data).hexdigest() for name, data in parts.items()},
        }

        buffer = io.BytesIO()

        with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
            for name, data in {**parts, 'manifest.json': dumped(manifest)}.items():
                archive.writestr(name, data)

        stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')

        return Bundle(f'finding-{finding_id}-evidence-{stamp}.zip', buffer.getvalue(), redact, len(flow_ids))
