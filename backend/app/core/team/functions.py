"""
The functions a team's agents talk to each other with, and the checks on
what a model puts into them. They change the team's board only, never the
workspace, so they need no approval.
"""

from typing import Any, Dict, List, Literal, Optional, Tuple

from pydantic import BaseModel, Field, ValidationError

from app.agents.providers.types import ToolSpec
from app.core.team.duties import COORDINATOR, REPORTER, RESEARCHER, VERIFIER


MAX_TASKS = 6


class Evidence(BaseModel):
    kind: Literal['flow', 'finding', 'scan', 'note', 'target', 'asset', 'file'] = Field(description='What it is: flow is a recorded request.')
    id:   int = Field(ge=1)


class Assignment(BaseModel):
    agent: str = Field(min_length=1, max_length=80, description='Name of a teammate from the list you were given.')
    title: str = Field(min_length=1, max_length=160, description='The task in a few words.')
    brief: str = Field(min_length=1, max_length=4000, description='What to find out, where to look, what counts as an answer.')


class Assign(BaseModel):
    tasks: List[Assignment] = Field(min_length=1, max_length=MAX_TASKS)


class ClaimIn(BaseModel):
    title:    str = Field(min_length=3, max_length=200, description='The problem, e.g. "Any user can read any invoice".')
    detail:   str = Field(min_length=1, max_length=6000, description='What happens and what it allows.')
    severity: Literal['critical', 'high', 'medium', 'low', 'info']
    steps:    str = Field(min_length=1, max_length=4000, description='Exact steps to repeat it, with accounts, ids and the answer to expect.')
    evidence: List[Evidence] = Field(min_length=1, max_length=20, description='Objects you read that show it.')
    url:      Optional[str] = Field(default=None, max_length=2000, description='Affected address.')


class VerdictIn(BaseModel):
    verdict:  Literal['confirmed', 'refuted', 'inconclusive']
    reason:   str = Field(min_length=1, max_length=4000, description='What you did, what you saw, and why that settles it.')
    evidence: List[Evidence] = Field(default_factory=list, max_length=20, description='Objects your verdict rests on.')


class MessageIn(BaseModel):
    to:   str = Field(min_length=1, max_length=80, description='Name of a teammate, or "everyone".')
    text: str = Field(min_length=1, max_length=3000)


class AskIn(BaseModel):
    agent:    str = Field(min_length=1, max_length=80, description='Name of a teammate.')
    question: str = Field(min_length=1, max_length=3000, description='A question they can answer without knowing your task.')


class Nothing(BaseModel):
    pass


FUNCTIONS: Dict[str, Tuple[type, str, Tuple[str, ...]]] = {
    'team_assign':   (Assign, 'Hand out tasks to teammates. They start when you finish and run at the same time.', (COORDINATOR,)),
    'team_board':    (Nothing, 'The shared board: the goal, who works on what, the claims with their verdicts, and messages.', (RESEARCHER, REPORTER)),
    'claim_submit':  (ClaimIn, 'Hand in a problem you believe is real. A teammate checks it independently.', (RESEARCHER,)),
    'claim_verdict': (VerdictIn, 'Your decision on the claim you were given. Call it once, when you are done checking.', (VERIFIER,)),
    'team_message':  (MessageIn, 'Tell a teammate something useful for their task. They read it as they work; do not wait for an answer.', (COORDINATOR, RESEARCHER)),
    'team_ask':      (AskIn, 'Ask a teammate and wait for their answer. Use it sparingly: it costs a full turn of theirs.', (RESEARCHER,)),
}


def flattened(model: type) -> Dict[str, Any]:
    """
    A model's JSON schema without `$ref`, which some providers refuse.
    """

    schema = model.model_json_schema()
    shared = schema.pop('$defs', {})

    def walk(value: Any) -> Any:
        if isinstance(value, dict):
            if '$ref' in value:
                return walk(shared[value['$ref'].rsplit('/', 1)[-1]])

            return {key: ({name: walk(item) for name, item in part.items()} if key == 'properties' else walk(part)) for key, part in value.items() if key != 'title' or not isinstance(part, str)}

        return [walk(item) for item in value] if isinstance(value, list) else value

    return {'properties': {}, **walk(schema)}


def specs(duty: str, helping: bool = False) -> Tuple[ToolSpec, ...]:
    """
    The functions of a duty; an agent answering a teammate's question may
    not ask or claim on the side.
    """

    names = [name for name, (_model, _text, duties) in FUNCTIONS.items() if duty in duties and (not helping or name == 'team_board')]

    return tuple(ToolSpec(name, FUNCTIONS[name][1], flattened(FUNCTIONS[name][0])) for name in names)


def parsed(name: str, arguments: Optional[Dict[str, Any]]) -> Any:
    """
    Raises:
        ValueError: The arguments do not fit, in words for the model.
    """

    try:
        return FUNCTIONS[name][0].model_validate(arguments or {})

    except ValidationError as error:
        first = error.errors()[0]

        raise ValueError(f'{".".join(str(part) for part in first["loc"])}: {first["msg"]}') from error
