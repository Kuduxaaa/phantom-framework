"""
Whether an answer passes the checks of a proof, decided by the matchers
the signatures use and never by a model.

A proof holds when its request passes every check each time it is sent
and its control passes them not once. Checks are fixed words and status
codes only: a pattern written by a model and run on a target's page could
keep the workstation busy for hours.
"""

from typing import Any, Dict, List, Literal, Sequence

from pydantic import BaseModel, Field, model_validator

from app.core.signatures.matchers import MatcherEngine


class Expect(BaseModel):
    """
    One check on an answer.
    """

    type:     Literal['word', 'status'] = Field(description='word: the text is in the answer. status: the answer has one of the codes.')
    part:     Literal['body', 'header', 'all'] = Field(default='body', description='Where a word is looked for.')
    words:    List[str] = Field(default_factory=list, max_length=10, description='For word: exact text; all of it must be there.')
    status:   List[int] = Field(default_factory=list, max_length=10, description='For status: any of these codes.')
    negative: bool = Field(default=False, description='Turn the check around.')

    @model_validator(mode='after')
    def filled(self) -> 'Expect':
        if self.type == 'word' and not (self.words and all(word.strip() and len(word) <= 500 for word in self.words)):
            raise ValueError('a word check needs its words')

        if self.type == 'status' and not self.status:
            raise ValueError('a status check needs its codes')

        return self


def answer_of(flow: Any) -> Dict[str, Any]:
    """
    A recorded exchange as the matchers read it.
    """

    body = flow.response_body
    headers: Dict[str, str] = {}

    for name, value in flow.response_headers:
        headers[name] = f'{headers[name]}\n{value}' if name in headers else value

    return {
        'status_code': flow.status_code or 0,
        'headers':     headers,
        'body':        body.content if body is not None and body.encoding == 'utf-8' else '',
    }


def passes(expect: Sequence[Expect], flow: Any) -> bool:
    """
    Whether an answer passes every check; no answer passes none.
    """

    if flow.error or not flow.status_code:
        return False

    return MatcherEngine.match_all([{**item.model_dump(), 'condition': 'and'} for item in expect], answer_of(flow), 'and')
