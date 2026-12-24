"""
API representations of Bridge objects.

Agents appear by their public id (`agt_…`). A task's context references
are filtered for the reader: an agent sees only references of resources
its grants let it read.
"""

from typing import Dict, Optional

from app.core.agents.principal import Principal
from app.core.bridge.refs import visible_refs
from app.models import AgentApproval, AgentConversation, AgentMessage, AgentTask
from app.schemas.bridge import ApprovalRead, ConversationRead, MessageRead, Participant, TaskRead


def participant(kind: str, agent_id: Optional[int], public: Dict[int, str]) -> Participant:
    """
    A participant with the agent's public id.
    """

    return Participant(kind=kind, agent_id=public.get(agent_id) if agent_id is not None else None)


def conversation_read(conversation: AgentConversation, public: Dict[int, str]) -> ConversationRead:
    """
    A conversation.
    """

    return ConversationRead(
        id                   = conversation.id,
        vault_id             = conversation.vault_id,
        title                = conversation.title,
        agent_id             = public.get(conversation.agent_id) if conversation.agent_id is not None else None,
        provider_id          = conversation.provider_id,
        pinned               = bool(conversation.pinned),
        archived_at          = conversation.archived_at,
        share_context        = bool(conversation.share_context),
        model                = conversation.model,
        sharing_confirmed_at = conversation.sharing_confirmed_at,
        allowed_tools        = conversation.allowed_tools,
        bypass_approvals     = bool(conversation.bypass_approvals),
        team_run_id          = conversation.team_run_id,
        scan_id              = conversation.scan_id,
        parent_id            = conversation.parent_id,
        created_by           = participant(conversation.created_by_kind, conversation.created_by_agent_id, public),
        created_at           = conversation.created_at,
        updated_at           = conversation.updated_at,
        last_seq             = conversation.last_seq or 0,
        last_event_id        = conversation.last_event_id,
        last_message_at      = conversation.last_message_at,
    )


def message_read(message: AgentMessage, public: Dict[int, str]) -> MessageRead:
    """
    A message.
    """

    return MessageRead(
        id              = message.id,
        conversation_id = message.conversation_id,
        vault_id        = message.vault_id,
        seq             = message.seq,
        sender          = participant(message.sender_kind, message.sender_agent_id, public),
        type            = message.type,
        content         = message.content or '',
        refs            = list(message.refs or []),
        task_id         = message.task_id,
        delivery        = message.delivery,
        failed_reason   = message.failed_reason,
        streaming       = bool(message.streaming),
        share_sensitive = bool(message.share_sensitive),
        attempts        = message.attempts or 0,
        created_at      = message.created_at,
        delivered_at    = message.delivered_at,
        failed_at       = message.failed_at,
        completed_at    = message.completed_at,
    )


def task_read(task: AgentTask, public: Dict[int, str], reader: Optional[Principal] = None) -> TaskRead:
    """
    A task as one reader sees it.
    """

    return TaskRead(
        id                  = task.id,
        vault_id            = task.vault_id,
        conversation_id     = task.conversation_id,
        requested_by        = participant(task.requested_by_kind, task.requested_by_agent_id, public),
        assigned_agent_id   = public.get(task.assigned_agent_id) if task.assigned_agent_id is not None else None,
        action              = task.action,
        instructions        = task.instructions or '',
        context_refs        = visible_refs(reader, task.context_refs),
        state               = task.state,
        state_reason        = task.state_reason,
        progress            = task.progress,
        result_text         = task.result_text,
        result_refs         = list(task.result_refs or []),
        error               = task.error,
        attempts            = task.attempts or 0,
        max_attempts        = task.max_attempts or 1,
        lease_expires_at    = task.lease_expires_at,
        deadline_at         = task.deadline_at,
        sensitive           = bool(task.sensitive),
        created_at          = task.created_at,
        updated_at          = task.updated_at,
        started_at          = task.started_at,
        completed_at        = task.completed_at,
        cancel_requested_at = task.cancel_requested_at,
    )


def approval_read(approval: AgentApproval, public: Dict[int, str]) -> ApprovalRead:
    """
    An approval.
    """

    return ApprovalRead(
        id              = approval.id,
        vault_id        = approval.vault_id,
        conversation_id = approval.conversation_id,
        task_id         = approval.task_id,
        message_id      = approval.message_id,
        requested_by    = participant('agent', approval.requested_by_agent_id, public),
        operation       = approval.operation,
        resources       = list(approval.resources or []),
        grant           = approval.grant,
        reason          = approval.reason,
        state           = approval.state,
        expires_at      = approval.expires_at,
        decided_at      = approval.decided_at,
        decided_by      = approval.decided_by,
        note            = approval.note,
        created_at      = approval.created_at,
    )
