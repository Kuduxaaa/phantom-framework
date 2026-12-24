"""
Match and replace tools: read and test the proxy's rewriting rules.

Agents can see which rules rewrite traffic and try rules on a sample
message; changing the saved rules is left to the user, because they
rewrite everything the user's browser sends and receives.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.mcp.toolkit import Toolkit
from app.schemas.rewrite import ReplaceRulesState, ReplaceRulesTest, ReplaceRulesTestResult


RULE_FORMAT = (
    'Rule object: {id?: uuid, enabled: bool = true, target: "request"|"response", '
    'part: "first_line"|"header"|"body", match: str (<= 512; empty only for "header", which adds `replace` as a header line), '
    'replace: str (<= 512; empty removes what matched), regex: bool = false, in_scope_only: bool = false, comment?: str}.'
)


def register(toolkit: Toolkit) -> None:
    """
    Register the match and replace tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('match_replace_get', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def match_replace_get() -> ReplaceRulesState:
        """
        The proxy's match and replace rules, in the order they run.

        Enabled rules rewrite every message of their direction that
        passes through the proxy (only in-scope hosts with in_scope_only),
        whether intercept is on or not.

        Returns:
            {rules: [{id, enabled, target, part, match, replace, regex, in_scope_only, comment}]}.
        """

        async with toolkit.services() as services:
            return services.rewrites.rules()

    @toolkit.tool('match_replace_test', requires=(Resource.TESTING, Action.READ), read_only=True)
    async def match_replace_test(
        sample:   Annotated[Dict[str, Any], Field(description='Message: {direction?, method, url, headers: [[name, value]], status_code?, body?, body_encoding?}; direction defaults to "response" when status_code is given.')],
        rules:    Annotated[Optional[List[Dict[str, Any]]], Field(description=f'Rules to try; omit to test the saved rules. {RULE_FORMAT}')] = None,
        in_scope: Annotated[bool, Field(description='Treat the sample host as in scope.')] = True,
    ) -> ReplaceRulesTestResult:
        """
        Show what match and replace rules make of a sample message; nothing is saved.

        Returns:
            {changed, first_line, headers: [[name, value]], body}.
        """

        payload = ReplaceRulesTest.model_validate({'rules': rules, 'sample': sample, 'in_scope': in_scope})

        async with toolkit.services() as services:
            return services.rewrites.test(payload)
