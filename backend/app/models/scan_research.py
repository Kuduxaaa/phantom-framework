"""
What a scan's research stage thought and did (`docs/guides/scan-research.md`).

A hypothesis is one thing that may be wrong with the target, with what it
rests on, what would prove or disprove it, and what became of it. Its
`causes` name the earlier hypotheses it came from, so the links always
point back and never form a circle. Steps are what was done, in order,
each with its short reason.
"""

from sqlalchemy import JSON, Column, ForeignKey, Index, Integer, String, Text

from app.models.base import BaseModel


HYPOTHESIS_STATES = ('open', 'testing', 'needs_input', 'checking', 'confirmed', 'refuted', 'inconclusive', 'dropped')


class ScanHypothesis(BaseModel):
    """
    One hypothesis of a scan.

    Attributes:
        because: Why it is worth testing, in a sentence or two.
        confirm_if: What would prove it.
        refute_if: What would disprove it.
        severity: How bad it would be.
        priority: 1 is tried first; 0 is the user's own pick.
        causes: `[{hypothesis_id, relation}]` of the hypotheses it came from.
        basis: `[{kind, id}]` it rests on.
        evidence: `[{kind, id}]` its verdict rests on.
        proof: The request, checks and control that repeat it.
        question: What the user was asked, with their `answer`.
        reason: Why the verdict is what it is.
    """

    __tablename__ = 'scan_hypotheses'

    scan_id = Column(Integer, ForeignKey('scans.id', ondelete='CASCADE'), nullable=False)
    statement = Column(String(300), nullable=False)
    because = Column(Text, nullable=False)
    confirm_if = Column(Text, nullable=False)
    refute_if = Column(Text, nullable=False)
    severity = Column(String(8), nullable=False)
    priority = Column(Integer, nullable=False)
    url = Column(Text, nullable=True)
    causes = Column(JSON, nullable=False, default=lambda: [])
    basis = Column(JSON, nullable=False, default=lambda: [])
    evidence = Column(JSON, nullable=False, default=lambda: [])
    proof = Column(JSON, nullable=True)
    state = Column(String(12), nullable=False, default='open', server_default='open')
    reason = Column(Text, nullable=True)
    question = Column(Text, nullable=True)
    answer = Column(Text, nullable=True)
    finding_id = Column(Integer, ForeignKey('findings.id', ondelete='SET NULL'), nullable=True, index=True)

    __table_args__ = (
        Index('ix_scan_hypothesis_scan', 'scan_id', 'id'),
    )


class ScanResearchStep(BaseModel):
    """
    One thing the research did or was told.

    Attributes:
        kind: `look`, `send`, `refused`, `verdict`, `repeat`, `control`,
            `check`, `question`, `answer`, `note` (from the user),
            `relay` (from an agent that steers), `pick`, `callback`,
            `setup` (a step a proof needs first) or `caveat` (what a
            proof leaves open).
        why: Its reason.
        outcome: What came of it.
        flow_id: The request it sent.
    """

    __tablename__ = 'scan_research_steps'

    scan_id = Column(Integer, ForeignKey('scans.id', ondelete='CASCADE'), nullable=False)
    hypothesis_id = Column(Integer, ForeignKey('scan_hypotheses.id', ondelete='CASCADE'), nullable=True, index=True)
    kind = Column(String(12), nullable=False)
    why = Column(Text, nullable=False)
    outcome = Column(Text, nullable=True)
    flow_id = Column(Integer, ForeignKey('proxy_flows.id', ondelete='SET NULL'), nullable=True, index=True)

    __table_args__ = (
        Index('ix_scan_research_step_scan', 'scan_id', 'id'),
    )
