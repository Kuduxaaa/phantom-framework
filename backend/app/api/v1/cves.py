"""
The local CVE library: search, state and update.
"""

import asyncio

from typing import List, Optional

from fastapi import APIRouter, Query
from pydantic import BaseModel

from app.api.deps import ContainerDep
from app.api.v1.connections.guard import UserOnly
from app.services.cve_library import CveLibrary


router = APIRouter(prefix='/cves', tags=['cves'])


class CveLibraryRead(BaseModel):
    updated_at: Optional[str] = None
    exploited:  int = 0
    scored:     int = 0
    kev_date:   Optional[str] = None
    epss_date:  Optional[str] = None


class CveEntry(BaseModel):
    cve_id:     str
    exploited:  bool
    date_added: Optional[str] = None
    due_date:   Optional[str] = None
    ransomware: Optional[str] = None
    vendor:     Optional[str] = None
    product:    Optional[str] = None
    name:       Optional[str] = None
    action:     Optional[str] = None
    epss:       Optional[float] = None
    percentile: Optional[float] = None


def library(container: ContainerDep) -> CveLibrary:
    return CveLibrary(container.settings.INTEL_DIR, getattr(container, 'cve_transport', None))


@router.get('', response_model=List[CveEntry])
async def search_cves(container: ContainerDep, q: str = Query(default='', max_length=200), limit: int = Query(default=50, ge=1, le=200)) -> List[dict]:
    """
    Exploited vulnerabilities by CVE id, vendor, product or name, newest
    first, each with its EPSS score; read from the local copy.
    """

    return await asyncio.to_thread(library(container).search, q, limit)


@router.get('/library', response_model=CveLibraryRead)
async def cve_library(container: ContainerDep) -> dict:
    """
    How old the local copy is and what it holds.
    """

    return await asyncio.to_thread(library(container).status)


@router.post('/library', response_model=CveLibraryRead, dependencies=UserOnly)
async def update_cve_library(container: ContainerDep) -> dict:
    """
    Download CISA KEV and EPSS again and replace the local copy.
    """

    return await library(container).update()
