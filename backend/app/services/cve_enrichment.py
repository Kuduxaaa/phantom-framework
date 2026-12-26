"""
CVE enrichment (`docs/guides/findings.md`, "CVE enrichment").

A finding that names a CVE can show NVD's CVSS metrics, its EPSS score
and whether CISA lists it as exploited. The data belongs to that CVE
only: it is shown next to the finding's own score and never replaces
it, and a finding without a CVE gets none. Reading cached data is
allowed to anyone who can read the finding; fetching from the three
services is the user's (agents are refused). Each source is read on
its own, so one failing leaves the others; the record is reused for a
day. The KEV catalog is kept in memory for a day. When EPSS or KEV cannot
be reached, the local CVE library answers instead.
"""

import asyncio
import json
import time

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import httpx

from app.core.agents.context import in_agent_call
from app.core.exceptions import InvalidValueError, PermissionDeniedError
from app.core.findings.cve import KEV_URL, epss_url, normal_cve, nvd_url, read_epss, read_kev, read_nvd
from app.models.cve_record import CveRecord
from app.services.cve_library import CveLibrary
from app.services.finding_service import FindingService


FRESH = timedelta(days=1)

TIMEOUT = 20.0

KEV_CACHE: Dict[str, Any] = {'at': 0.0, 'catalog': None}


def aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


class CveEnrichmentService(FindingService):
    """
    Published data for a finding's CVE.
    """

    def __init__(self, session: Any, bus: Any, transport: Optional[httpx.AsyncBaseTransport] = None, library: Optional[CveLibrary] = None):
        super().__init__(session, bus)
        self.transport = transport
        self.library = library

    async def get_json(self, client: httpx.AsyncClient, url: str) -> Any:
        response = await client.get(url, headers={'Accept': 'application/json'})
        response.raise_for_status()

        return response.json() if response.content else {}

    async def kev_catalog(self, client: httpx.AsyncClient) -> Dict[str, Any]:
        if KEV_CACHE['catalog'] is None or time.monotonic() - KEV_CACHE['at'] > FRESH.total_seconds():
            KEV_CACHE['catalog'] = await self.get_json(client, KEV_URL)
            KEV_CACHE['at'] = time.monotonic()

        return KEV_CACHE['catalog']

    async def fetch(self, cve: str) -> CveRecord:
        """
        Read the three sources and store what each said.
        """

        record = await self.session.get(CveRecord, cve) or CveRecord(cve_id=cve)
        errors: Dict[str, str] = {}

        async with httpx.AsyncClient(transport=self.transport, timeout=TIMEOUT, follow_redirects=False) as client:
            for name, read in (
                ('nvd', lambda: self.get_json(client, nvd_url(cve))),
                ('epss', lambda: self.get_json(client, epss_url(cve))),
                ('kev', lambda: self.kev_catalog(client)),
            ):
                try:
                    data = await read()
                    body = json.dumps(data)
                    value = read_nvd(body, cve) if name == 'nvd' else read_epss(body, cve) if name == 'epss' else read_kev(data, cve)
                    setattr(record, name, value)
                except (httpx.HTTPError, ValueError, TypeError) as error:
                    if name != 'nvd' and self.library is not None and self.library.path.is_file():
                        setattr(record, name, await asyncio.to_thread(self.library.epss_of if name == 'epss' else self.library.kev_of, cve))
                    else:
                        errors[name] = f'{error.__class__.__name__}'[:100]

        record.errors = errors or None
        record.fetched_at = datetime.now(timezone.utc)
        self.session.add(record)
        await self.commit()

        return record

    async def enrichment(self, finding_id: int, refresh: bool = False) -> Dict[str, Any]:
        """
        The published data of the finding's CVE, fetched when missing or
        stale (or on `refresh`) by the user.

        Raises:
            InvalidValueError: The finding names no CVE.
        """

        finding = await self.get(finding_id)
        cve = normal_cve(finding.cve_id)

        if cve is None:
            raise InvalidValueError('This finding names no CVE; published scores apply only to the CVE they describe', details={'field': 'cve_id'})

        record = await self.session.get(CveRecord, cve)
        stale = record is None or datetime.now(timezone.utc) - aware(record.fetched_at) > FRESH

        if refresh or stale:
            if in_agent_call():
                if record is None:
                    raise PermissionDeniedError('Fetching CVE data is for the user', details={'action': 'cve_enrichment'})
            else:
                record = await self.fetch(cve)

        return {
            'cve_id':     cve,
            'nvd':        record.nvd,
            'epss':       record.epss,
            'kev':        record.kev,
            'errors':     record.errors,
            'fetched_at': aware(record.fetched_at).isoformat() if record.fetched_at else None,
        }
