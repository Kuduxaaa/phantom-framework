"""
Signature tools: the YAML detection templates run by the signature engine.

Built-in signatures are read-only; they can only be enabled or disabled.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.models import SignatureSource
from app.mcp.toolkit import Toolkit
from app.mcp.tools.params import SignaturePk
from app.schemas.signature import (
    SignatureCreate,
    SignatureDetail,
    SignatureRead,
    SignatureUpdate,
    ValidationReport,
)


Template = Annotated[str, Field(description='Complete YAML template (id, name, severity, requests, matchers, ...).')]


def register(toolkit: Toolkit) -> None:
    """
    Register the signature tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('signature_list', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def signature_list(
        search:   Annotated[Optional[str], Field(description='Name or template id substring.', max_length=255)] = None,
        category: Annotated[Optional[str], Field(description='Category, e.g. "injection".', max_length=100)] = None,
        source:   Annotated[Optional[SignatureSource], Field(description='"builtin" or "user".')] = None,
        active:   Annotated[Optional[bool], Field(description='Only enabled (true) or disabled (false).')] = None,
    ) -> List[SignatureRead]:
        """
        List detection signatures without their templates.

        Returns:
            [Signature] with id (numeric key), signature_id (template id),
            name, severity, category, tags, is_active, source.
        """

        async with toolkit.services() as services:
            return await services.signatures.list(search, category, source, active)

    @toolkit.tool('signature_get', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def signature_get(signature_pk: SignaturePk) -> SignatureDetail:
        """
        Get a signature with its YAML template and parsed matchers.

        Returns:
            Signature plus template, matchers, extractors, references.
        """

        async with toolkit.services() as services:
            return SignatureDetail.model_validate(await services.signatures.get(signature_pk))

    @toolkit.tool('signature_validate', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def signature_validate(template: Template) -> ValidationReport:
        """
        Parse and validate a YAML template with the backend engine without saving it.

        Use before signature_create / signature_update.

        Returns:
            {valid, errors: [str], metadata {id, name, severity, requests, matchers}}.
        """

        async with toolkit.services() as services:
            return services.signatures.validate(template)

    @toolkit.tool('signature_create', requires=(Resource.TESTING, Action.CREATE), workstation=True)
    async def signature_create(template: Template) -> SignatureDetail:
        """
        Create a user signature from a YAML template; it is enabled at once.

        Fails with "signature_invalid" (details list the errors) or
        "conflict" when the template id is taken.

        Returns:
            The created signature.
        """

        payload = SignatureCreate.model_validate({'template': template})

        async with toolkit.services() as services:
            return await services.signatures.create(payload)

    @toolkit.tool('signature_update', requires=(Resource.TESTING, Action.UPDATE), workstation=True, idempotent=True)
    async def signature_update(signature_pk: SignaturePk, template: Template) -> SignatureDetail:
        """
        Replace the YAML template of a user signature.

        Built-in signatures are read-only ("conflict"); create a copy instead.

        Returns:
            The updated signature.
        """

        payload = SignatureUpdate.model_validate({'template': template})

        async with toolkit.services() as services:
            return await services.signatures.update(signature_pk, payload)

    @toolkit.tool('signature_set_active', requires=(Resource.TESTING, Action.UPDATE), workstation=True, idempotent=True)
    async def signature_set_active(
        signature_pk: SignaturePk,
        active:       Annotated[bool, Field(description='true enables the signature for scans, false disables it.')],
    ) -> SignatureDetail:
        """
        Enable or disable a signature, built-in or user.

        Returns:
            The updated signature.
        """

        payload = SignatureUpdate.model_validate({'is_active': active})

        async with toolkit.services() as services:
            return await services.signatures.update(signature_pk, payload)

    @toolkit.tool('signature_delete', requires=(Resource.TESTING, Action.DELETE), workstation=True, destructive=True)
    async def signature_delete(signature_pk: SignaturePk) -> Dict[str, Any]:
        """
        Delete a user signature. Built-in signatures cannot be deleted; disable them.

        Returns:
            {deleted: signature_pk}.
        """

        async with toolkit.services() as services:
            await services.signatures.delete(signature_pk)

        return {'deleted': signature_pk}
