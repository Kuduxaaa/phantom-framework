"""
What will be shared with a provider (`docs/agents/model-providers.md`,
"What is shared"), shown and confirmed before the first message of a
conversation: the destination, the provider principal's redacted view of
the workspace context, the attached references (ids only, sensitive ones
flagged: they need approval) and the functions offered.
"""

from urllib.parse import urlsplit

from app.core.bridge.context_view import NOTICE, shape_view
from app.core.bridge.refs import ref_allowed
from app.core.exceptions import InvalidStateError
from app.runtime.bridge_state import BridgeState
from app.schemas.providers import PreviewRef, PreviewRequest, SharingPreview
from app.services.agents import refuse_agents
from app.services.bridge.context import ContextService
from app.services.providers.access import ProviderAccess
from app.services.providers.policy import SENSITIVE_KINDS
from app.services.providers.turns.framing import provider_principal


class PreviewService(ProviderAccess):
    """
    The sharing preview.
    """

    async def preview(self, provider_id: int, payload: PreviewRequest, bridge_state: BridgeState) -> SharingPreview:
        """
        What a message would share.

        Raises:
            InvalidStateError: The provider has no grant token.
        """

        refuse_agents('provider.preview')

        provider = await self.provider(provider_id)
        token = await self.grant_token(provider)

        if token is None:
            raise InvalidStateError('This provider was removed', details={'provider_id': provider_id})

        principal = provider_principal(provider, token)
        contexts = ContextService(self.session, self.bus, self.runtime, bridge_state)
        reveal = await contexts.reveals(principal)

        view = None

        if payload.share_context:
            entry = await contexts.entry(None)
            view = shape_view(entry.context, principal, reveal) if entry is not None else None

        refs = [
            PreviewRef(kind=str(ref.get('kind')), id=str(ref.get('id')), sensitive=ref.get('kind') in SENSITIVE_KINDS, visible=ref_allowed(principal, str(ref.get('kind'))))
            for ref in payload.refs
        ]

        tools = self.state.tools
        offered = await tools.allowed(principal) if tools is not None else []
        auto = list(token.auto_approve or [])

        return SharingPreview(
            provider_id    = provider.id,
            display_name   = provider.display_name,
            destination    = urlsplit(provider.base_url).netloc,
            mode           = provider.mode,
            model          = provider.model,
            context        = view,
            context_shared = view is not None,
            redacted       = not reveal,
            refs           = refs,
            sensitive      = sum(1 for ref in refs if ref.sensitive and ref.visible),
            tools_offered  = len(offered),
            tools_ask      = sum(1 for item in offered if item.asks(auto)),
            notice         = NOTICE,
        )
