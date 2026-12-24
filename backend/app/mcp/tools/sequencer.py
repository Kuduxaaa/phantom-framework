"""
Randomness analysis tool (`docs/guides/sequencer.md`).
"""

from typing import Annotated, Any, Dict, List, Literal, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.schemas.sequencer import SequencerRequest, SequencerSource


def register(toolkit: Toolkit) -> None:
    """
    Register the sequencer tool.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('sequencer_analyze', requires=(Resource.HTTP_EVIDENCE, Action.READ), read_only=True)
    async def sequencer_analyze(
        kind:     Annotated[Optional[Literal['cookie', 'header', 'body']], Field(description='Read tokens from history: a Set-Cookie cookie, a response header, or a body pattern.')] = None,
        name:     Annotated[Optional[str], Field(max_length=200, description='Cookie or header name.')] = None,
        pattern:  Annotated[Optional[str], Field(max_length=200, description='Regular expression for body tokens; group 1 when it has one.')] = None,
        search:   Annotated[Optional[str], Field(max_length=255, description='History search choosing the flows (same language as flow_list).')] = None,
        limit:    Annotated[int, Field(ge=1, le=20_000)] = 5000,
        samples:  Annotated[Optional[List[str]], Field(max_length=20_000, description='Tokens to analyse instead of reading history.')] = None,
    ) -> Dict[str, Any]:
        """
        Estimate how unpredictable tokens are (session ids, CSRF or reset tokens): effective bits by position, duplicates, FIPS 140-2 bit tests where they apply, a verdict (insufficient, weak, reasonable, strong) and the limits of what statistics can show. The result never contains the tokens.

        Returns:
            {samples, distinct, duplicates, alphabet, estimated_bits,
            verdict, summary, positions, fips, fips_note, limitations,
            flows_read}.
        """

        source = SequencerSource(kind=kind, name=name, pattern=pattern, search=search, limit=limit) if kind else None
        request = SequencerRequest(samples=samples if source is None else None, source=source)

        async with toolkit.services() as services:
            return (await services.sequencer.analyze(request)).model_dump(mode='json')
