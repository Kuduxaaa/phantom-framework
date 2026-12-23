"""
Access check: does an answer meant for one account reach another?
(`docs/guides/access-check.md`)

Pure functions with no I/O. `credentials` takes a request's sign-in away
and recognises whose it was, `selection` decides which captured requests
are worth sending, `content` breaks a body into comparable facts, and
`judge` turns two answers into a verdict and a row of verdicts into what
the tester should look at.
"""

from app.core.access.content import Answer, Content, read_content
from app.core.access.credentials import (
    SignIn,
    carries_credentials,
    credentials_of,
    matching_owner,
    sign_in_key,
    without_credentials,
)
from app.core.access.judge import Judgement, RowFacts, judge, row_change, row_facts, row_score, row_state, usable
from app.core.access.selection import SAFE_METHODS, request_key, skip_reason


__all__ = [
    'Answer',
    'Content',
    'Judgement',
    'RowFacts',
    'SAFE_METHODS',
    'SignIn',
    'carries_credentials',
    'credentials_of',
    'judge',
    'matching_owner',
    'read_content',
    'request_key',
    'row_change',
    'row_facts',
    'row_score',
    'row_state',
    'sign_in_key',
    'skip_reason',
    'usable',
    'without_credentials',
]
