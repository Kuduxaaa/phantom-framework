"""
CVE tools: what was published lately, from the copy on this machine.
"""

import asyncio

from typing import Annotated, Any, Dict

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.redaction import redact_data
from app.mcp.toolkit import Toolkit
from app.services.cve_library import CveLibrary
from app.services.cve_recent import technologies


def register(toolkit: Toolkit) -> None:
    """
    Register the CVE tools.
    """

    @toolkit.tool('cve_recent', requires=(Resource.WORKSPACE, Action.READ), read_only=True)
    async def cve_recent(
        limit: Annotated[int, Field(ge=1, le=200, description='Most CVEs listed.')] = 20,
    ) -> Dict[str, Any]:
        """
        CVEs published in the 30 days before the user last updated the CVE library, those of
        a technology in the inventory first, then the newest.

        A listed technology means the product is named, not that the version seen here is
        affected. without_product counts the CVEs that name no product yet. Nothing is downloaded; as_of null means the library holds
        none, and only the user can update it.

        Returns:
            {as_of, last_7_days, last_30_days, matching, without_product, items: [{cve_id,
            published, severity, score, cvss_version, summary, exploited, epss,
            technologies}], redacted}.
        """

        disclosure = await toolkit.disclosure()

        async with toolkit.services() as services:
            inventory = await technologies(services.session)

        library = CveLibrary(toolkit.container.settings.INTEL_DIR)
        view = await asyncio.to_thread(library.recent, inventory, limit)

        return {**(view if disclosure.reveal else redact_data(view)), **disclosure.marker}
