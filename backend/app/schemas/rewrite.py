"""
Match and replace rules of the proxy: what clients send and read.
"""

from typing import Annotated, List, Literal, Optional
from uuid import UUID

from pydantic import Field, StringConstraints

from app.core.proxy.rewrite import MAX_RULES
from app.schemas.common import ReadSchema, Schema
from app.schemas.intercept import InterceptRuleSample


RewriteTarget = Literal['request', 'response']

RewritePartName = Literal['first_line', 'header', 'body']

RewriteText = Annotated[str, StringConstraints(max_length=512)]

RewriteNote = Annotated[str, StringConstraints(max_length=256)]


class ReplaceRuleSpec(Schema):
    """
    A match and replace rule as sent by a client.

    Attributes:
        id: UUID; a new one is assigned when omitted.
        enabled: Disabled rules are kept but skipped.
        target: 'request' or 'response'.
        part: 'first_line', 'header' or 'body'.
        match: Text or pattern; empty only for a header rule, which then
            adds `replace` as a header line.
        replace: Replacement; empty removes what matched.
        regex: Treat `match` as a regular expression.
        in_scope_only: Apply only to hosts in the capture workspace's scope.
        comment: Free note.
    """

    id:            Optional[UUID] = None
    enabled:       bool = True
    target:        RewriteTarget
    part:          RewritePartName
    match:         RewriteText = ''
    replace:       RewriteText = ''
    regex:         bool = False
    in_scope_only: bool = False
    comment:       RewriteNote = ''


class ReplaceRuleRead(ReadSchema):
    """
    A saved match and replace rule.
    """

    id:            UUID
    enabled:       bool
    target:        RewriteTarget
    part:          RewritePartName
    match:         str
    replace:       str
    regex:         bool
    in_scope_only: bool
    comment:       str


class ReplaceRulesUpdate(Schema):
    """
    The full ordered rule list; [] removes every rule.
    """

    rules: List[ReplaceRuleSpec] = Field(default_factory=list, max_length=MAX_RULES)


class ReplaceRulesState(ReadSchema):
    """
    The saved rules, in the order they run.
    """

    rules: List[ReplaceRuleRead]


class ReplaceRulesTest(Schema):
    """
    Run rules on a sample message without changing anything.

    Attributes:
        rules: Rules to test; omit to test the saved ones.
        in_scope: Treat the sample host as in scope.
        sample: The message (headers and body are those of the tested
            message).
    """

    rules:    Optional[List[ReplaceRuleSpec]] = Field(default=None, max_length=MAX_RULES)
    in_scope: bool = True
    sample:   InterceptRuleSample


class ReplaceRulesTestResult(ReadSchema):
    """
    The sample after the rules ran.

    Attributes:
        changed: Whether any rule changed it.
        first_line: Request or status line after the rules.
        headers: Header lines after the rules.
        body: Body after the rules, as UTF-8 text (invalid bytes replaced).
    """

    changed:    bool
    first_line: str
    headers:    List[List[str]]
    body:       str
