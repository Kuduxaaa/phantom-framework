"""
The operation plan (`docs/roadmap/m11-autonomous-operations.md`): the
orchestrator's executable work graph for one authorized engagement.

A plan holds objectives and the facts they produce. The pure graph logic
in `app.core.plan` validates a committed graph, computes the ready frontier
and the fact-invalidation closure; this module is only how a plan is kept.
A plan never widens scope or permissions: every objective runs inside the
engagement's scope, rules and emergency stop, exactly as any other work.
"""

from sqlalchemy import Boolean, Column, ForeignKey, Integer, JSON, String, Text, UniqueConstraint, false
from sqlalchemy.orm import relationship

from app.models.base import BaseModel


class OperationPlan(BaseModel):
    """
    One operation plan.

    Attributes:
        conversation_id: The agent conversation it is driven from, if any.
        target_id: The target it assesses, if it is bound to one.
        goal: What the operation is for, in the operator's words.
        status: `active` while it is being worked, `closed` once it is done.
        revision: Bumped on every committed change, so a caller that holds
            a stale view is told to re-read rather than overwrite silently.
            The database checks it too: of two changes made at the same
            moment from one revision, only the first is stored.
    """

    __tablename__ = 'operation_plans'

    conversation_id = Column(Integer, ForeignKey('agent_conversations.id', ondelete='CASCADE'), nullable=True, index=True)
    target_id = Column(Integer, ForeignKey('targets.id', ondelete='CASCADE'), nullable=True, index=True)

    goal = Column(Text, nullable=True)
    status = Column(String(16), nullable=False, default='active', server_default='active', index=True)
    revision = Column(Integer, nullable=False, default=1, server_default='1')

    objectives = relationship('PlanObjective', backref='plan', cascade='all, delete-orphan', order_by='PlanObjective.position')
    facts = relationship('PlanFact', backref='plan', cascade='all, delete-orphan')

    __mapper_args__ = {'version_id_col': revision, 'version_id_generator': False}


class PlanObjective(BaseModel):
    """
    One bounded objective of a plan.

    Its prerequisites are real, not advice: the orchestrator dispatches it
    only once every one holds. `obj_key` is the stable id used inside the
    plan — in prerequisites, in `parent_key`, and as a fact's producer.

    Attributes:
        obj_key: Stable id of the objective within its plan.
        position: Order the objective was committed in, for a stable view.
        blocked_by: Objective keys that must all be completed first.
        any_of: Groups of objective keys; one of each group must complete.
        required_fact_ids: Fact ids that must hold before it is ready.
        produces_fact_ids: Fact ids this objective may record.
        parent_key: The umbrella objective this one belongs to, if any.
        status: `pending`, `blocked`, `active`, `completed` or `cancelled`.
        outcome: Once completed: `finding`, `no-finding` or `objective-met`.
        severity: Severity of the finding, when the outcome is one:
            `info`, `low`, `medium`, `high` or `critical`.
        evidence_path: Where the evidence for the outcome is kept.
        blocked_reason: Why it is blocked, when it is.
    """

    __tablename__ = 'plan_objectives'

    plan_id = Column(Integer, ForeignKey('operation_plans.id', ondelete='CASCADE'), nullable=False, index=True)

    obj_key = Column(String(80), nullable=False, index=True)
    position = Column(Integer, nullable=False, default=0)
    title = Column(Text, nullable=False)
    phase = Column(String(40), nullable=True)
    priority = Column(Integer, nullable=False, default=0)

    blocked_by = Column(JSON, nullable=False, default=lambda: [])
    any_of = Column(JSON, nullable=False, default=lambda: [])
    required_fact_ids = Column(JSON, nullable=False, default=lambda: [])
    produces_fact_ids = Column(JSON, nullable=False, default=lambda: [])
    parent_key = Column(String(80), nullable=True)

    status = Column(String(16), nullable=False, default='pending', server_default='pending', index=True)
    outcome = Column(String(16), nullable=True)
    severity = Column(String(12), nullable=True)
    evidence_path = Column(Text, nullable=True)
    blocked_reason = Column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint('plan_id', 'obj_key', name='uq_plan_objective_key'),
    )


class PlanFact(BaseModel):
    """
    A fact a completed objective produced, backed by evidence.

    A required fact is only satisfied by a recorded, un-revoked fact whose
    producer completed and whose evidence path is set. Revoking a fact
    blocks every objective that depended on it and had no other route.

    Attributes:
        fact_key: The fact id, unique within its plan.
        producer_key: The objective key that produced it.
        evidence_path: Where the evidence is kept.
        revoked: Whether the fact has been withdrawn.
        revoked_reason: Why it was withdrawn, when it was.
    """

    __tablename__ = 'plan_facts'

    plan_id = Column(Integer, ForeignKey('operation_plans.id', ondelete='CASCADE'), nullable=False, index=True)

    fact_key = Column(String(80), nullable=False, index=True)
    producer_key = Column(String(80), nullable=False)
    evidence_path = Column(Text, nullable=False)
    revoked = Column(Boolean, nullable=False, default=False, server_default=false())
    revoked_reason = Column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint('plan_id', 'fact_key', name='uq_plan_fact_key'),
    )
