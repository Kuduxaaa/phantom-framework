"""
The task state machine (`docs/agents/bridge-protocol.md`, "Task states").

Pure: which state may follow which, and which states are final. The task
service applies these rules with conditional updates, so two concurrent
changes can never both succeed from the same state.
"""

from enum import Enum
from typing import Dict, FrozenSet

from app.core.exceptions import InvalidStateError


class TaskState(str, Enum):
    """
    Where a task is in its lifecycle.
    """

    QUEUED            = 'queued'
    DELIVERED         = 'delivered'
    RUNNING           = 'running'
    AWAITING_APPROVAL = 'awaiting_approval'
    PAUSED            = 'paused'
    COMPLETED         = 'completed'
    FAILED            = 'failed'
    CANCELLED         = 'cancelled'
    EXPIRED           = 'expired'


FINAL: FrozenSet[TaskState] = frozenset({TaskState.COMPLETED, TaskState.FAILED, TaskState.CANCELLED, TaskState.EXPIRED})

OPEN: FrozenSet[TaskState] = frozenset(set(TaskState) - FINAL)

LEASED: FrozenSet[TaskState] = frozenset({TaskState.DELIVERED, TaskState.RUNNING})

TRANSITIONS: Dict[TaskState, FrozenSet[TaskState]] = {
    TaskState.QUEUED: frozenset({
        TaskState.DELIVERED, TaskState.PAUSED, TaskState.FAILED, TaskState.CANCELLED, TaskState.EXPIRED,
    }),
    TaskState.DELIVERED: frozenset({
        TaskState.RUNNING, TaskState.COMPLETED, TaskState.QUEUED, TaskState.PAUSED,
        TaskState.FAILED, TaskState.CANCELLED, TaskState.EXPIRED,
    }),
    TaskState.RUNNING: frozenset({
        TaskState.COMPLETED, TaskState.AWAITING_APPROVAL, TaskState.QUEUED, TaskState.PAUSED,
        TaskState.FAILED, TaskState.CANCELLED, TaskState.EXPIRED,
    }),
    TaskState.AWAITING_APPROVAL: frozenset({
        TaskState.RUNNING, TaskState.PAUSED, TaskState.FAILED, TaskState.CANCELLED, TaskState.EXPIRED,
    }),
    TaskState.PAUSED: frozenset({TaskState.QUEUED, TaskState.CANCELLED, TaskState.EXPIRED}),
    TaskState.COMPLETED: frozenset(),
    TaskState.FAILED: frozenset(),
    TaskState.CANCELLED: frozenset(),
    TaskState.EXPIRED: frozenset(),
}


def can_move(current: str, target: TaskState) -> bool:
    """
    Whether a task may move from one state to another.

    Args:
        current: Stored state.
        target: Requested state.

    Returns:
        True when the transition is allowed.
    """

    try:
        return target in TRANSITIONS[TaskState(current)]

    except ValueError:
        return False


def ensure_move(task_id: int, current: str, target: TaskState) -> None:
    """
    Refuse a transition the state machine does not allow.

    Args:
        task_id: Task, for the error.
        current: Stored state.
        target: Requested state.

    Raises:
        InvalidStateError: `invalid_state` with details {task_id, state,
            requested}.
    """

    if not can_move(current, target):
        raise InvalidStateError(
            f'Task {task_id} cannot move from {current} to {target.value}',
            details = {'task_id': task_id, 'state': current, 'requested': target.value},
        )
