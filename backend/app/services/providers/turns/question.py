"""
A question the model asks the user in the middle of its work
(`docs/agents/model-providers.md`, "Working tools").

The question is an ordinary message of the conversation and the user answers
with an ordinary message. The turn waits meanwhile, so what the model read
so far is still in front of it; the answer reaches it as the user's next
message. A conversation the user lets run on its own is never held up.
"""

import asyncio
import json
import time

from typing import List, Tuple

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.agents.providers.types import ToolCall, ToolSpec
from app.core.bridge.protocol import MessageType
from app.core.bridge.tasks import FINAL


QUESTION_FUNCTION = 'question'

WAIT_SECONDS = 3600.0

LOOK_SECONDS = 5.0

ANSWERED = 'The user answered. Their message is next.'

ALONE = 'The user lets you work on your own here, so do not ask. Decide yourself, and say in your answer what you assumed.'

NOBODY = 'Nobody answered. Do what you can without the answer, then say what you still need to know.'


class Question(BaseModel):
    """
    What the model may ask.
    """

    model_config = ConfigDict(extra='forbid')

    question: str = Field(min_length=1, max_length=2000, description='One question, understandable on its own.')
    options:  List[str] = Field(default_factory=list, max_length=6, description='Answers to choose from, the one you recommend first. The user can always answer in their own words.')


QUESTION_SPEC = ToolSpec(
    QUESTION_FUNCTION,
    'Ask the user one question and wait for the answer. Only for a decision that is theirs and that you cannot settle from what you can read. Never ask for permission to run a function: Phantom does that.',
    Question.model_json_schema(),
)


def question_text(asked: Question) -> str:
    """
    The question as the user sees it.
    """

    return '\n'.join([asked.question.strip(), *([''] if asked.options else []), *(f'{number}. {" ".join(option.split())[:300]}' for number, option in enumerate(asked.options, 1))])


async def ask_user(context, call: ToolCall) -> Tuple[str, bool]:
    """
    Ask, and wait for the user's next message.

    Args:
        context: The `CallContext` of the turn.
        call: The model's call.

    Returns:
        The tool message for the model, and whether the call failed.
    """

    try:
        asked = Question.model_validate(call.arguments or {})

    except ValidationError as error:
        return json.dumps({'error': {'code': 'invalid_value', 'message': error.errors()[0]['msg']}}), True

    bridge = context.bridge

    if await bridge.bypasses(context.conversation):
        return ALONE, False

    if not await bridge.has_pending(context.conversation):
        await bridge.post(context.conversation, MessageType.TEXT, question_text(asked), context.task_id)
        await bridge.progress(context.principal, context.task_id, context.lease_id, 'Waiting for your answer')

    deadline = time.monotonic() + WAIT_SECONDS

    while time.monotonic() < deadline:
        context.handle.wake.clear()

        if await bridge.has_pending(context.conversation):
            await bridge.progress(context.principal, context.task_id, context.lease_id, 'Thinking')

            return ANSWERED, False

        task = await bridge.task(context.task_id)

        if task is None or task.state in {state.value for state in FINAL}:
            return NOBODY, False

        try:
            await asyncio.wait_for(context.handle.wake.wait(), LOOK_SECONDS)

        except TimeoutError:
            continue

    return NOBODY, False
