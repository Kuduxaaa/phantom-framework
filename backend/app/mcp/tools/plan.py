"""
Operation-plan tools: commit an executable graph of objectives for an
engagement, read its ready frontier, and advance it one objective or fact
at a time. Validation, the ready frontier and fact invalidation are the
plan's; every objective still runs inside the engagement rules.
"""

from typing import Annotated, Any, Dict, List, Optional

from pydantic import Field

from app.core.agents.permissions import Action, Resource
from app.core.plan import Outcome, Status
from app.mcp.toolkit import Toolkit
from app.schemas.plan import DispatchRequest, FactRecord, FactRevoke, FindingCommit, ObjectiveSpec, ObjectiveUpdate, PlanCommit, PlaybookCommit, SinkCommit, SinkSpec


PlanId = Annotated[int, Field(description='The operation plan id.', ge=1)]
ObjectivesArg = Annotated[List[ObjectiveSpec], Field(description='The complete set of objectives. Each has a stable "key", a "title", optional "prereqs" (blocked_by, any_of, required_fact_ids), "produces_fact_ids" and "parent_key". Prerequisites are real gates: an objective is dispatched only once they all hold.')]
SinksArg = Annotated[List[SinkSpec], Field(description='The static-analysis sinks to confirm. Each has a "title", a "cwe" (e.g. "CWE-89"), the source "file" and "line", and, when the scan could follow the route, the "affected_url" and "affected_parameter" it is reached through, plus an optional "severity". A sink with no affected_url is skipped — there is no endpoint to confirm it against.')]
Revision = Annotated[int, Field(description='The plan revision this change is built on, from the last plan you read; a stale revision is refused.', ge=1)]


def register(toolkit: Toolkit) -> None:
    """
    Register the operation-plan tools.

    Args:
        toolkit: Tool registry bound to the runtime.
    """

    @toolkit.tool('plan_playbooks', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_playbooks() -> List[Dict[str, Any]]:
        """
        The methodology playbooks: ready-to-commit operation-plan templates
        for common engagements (web application, API, external network).
        Each encodes expert methodology as a graph — mapping before testing,
        won state carried between steps, objectives tagged with their ATT&CK
        tactic. Start from one with plan_from_playbook instead of a blank
        plan, then replan as you learn.

        Returns:
            [{id, title, description, objective_count, phases}].
        """

        async with toolkit.services() as services:
            return [playbook.model_dump(mode='json') for playbook in await services.plan.playbooks()]

    @toolkit.tool('plan_from_playbook', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_from_playbook(
        playbook:        Annotated[str, Field(description='The playbook id, from plan_playbooks (e.g. "web-app", "api", "external-network").', min_length=1, max_length=80)],
        goal:            Annotated[Optional[str], Field(description='What this operation is for, in your words.', max_length=4000)] = None,
        conversation_id: Annotated[Optional[int], Field(description='The agent conversation the plan is driven from.', ge=1)] = None,
        target_id:       Annotated[Optional[int], Field(description='The target the plan assesses.', ge=1)] = None,
    ) -> Dict[str, Any]:
        """
        Commit a new operation plan from a playbook's objectives. The
        response carries the ready frontier, as plan_commit does.

        Returns:
            The plan with its objectives, facts and ready frontier.
        """

        async with toolkit.services() as services:
            return (await services.plan.from_playbook(PlaybookCommit(playbook=playbook, goal=goal, conversation_id=conversation_id, target_id=target_id))).model_dump(mode='json')

    @toolkit.tool('plan_from_sinks', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_from_sinks(
        sinks:           SinksArg,
        goal:            Annotated[Optional[str], Field(description='What this operation is for, in your words.', max_length=4000)] = None,
        conversation_id: Annotated[Optional[int], Field(description='The agent conversation the plan is driven from.', ge=1)] = None,
        target_id:       Annotated[Optional[int], Field(description='The target the plan assesses.', ge=1)] = None,
    ) -> Dict[str, Any]:
        """
        Commit a new operation plan that confirms static-analysis sinks
        dynamically — the SAST→DAST bridge. Each sink that names an endpoint
        becomes an objective to prove that weakness on the running
        application, placed in the kill-chain phase its CWE class sits in, and
        producing a fact named for the source line so the dynamic proof
        returns to the code. A sink with no endpoint is skipped; it is refused
        if that leaves nothing to confirm.

        Returns:
            The plan with its objectives, facts and ready frontier.
        """

        async with toolkit.services() as services:
            return (await services.plan.from_sinks(SinkCommit(sinks=sinks, goal=goal, conversation_id=conversation_id, target_id=target_id))).model_dump(mode='json')

    @toolkit.tool('plan_from_findings', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_from_findings(
        target_id:       Annotated[Optional[int], Field(description="Confirm this target's stored findings.", ge=1)] = None,
        scan_id:         Annotated[Optional[int], Field(description="Confirm the findings of this scan.", ge=1)] = None,
        goal:            Annotated[Optional[str], Field(description='What this operation is for, in your words.', max_length=4000)] = None,
        conversation_id: Annotated[Optional[int], Field(description='The agent conversation the plan is driven from.', ge=1)] = None,
    ) -> Dict[str, Any]:
        """
        Commit a new operation plan that confirms stored static findings
        dynamically — the SAST→DAST bridge driven from the findings store
        rather than from sinks passed in. The named target's (or scan's)
        findings are read; each that carries a source line and an endpoint
        becomes an objective to prove that weakness on the running application,
        producing a fact named for the source line so the dynamic proof returns
        to the code. The findings store is only read. Name a target_id or a
        scan_id; it is refused if nothing confirmable is found.

        Returns:
            The plan with its objectives, facts and ready frontier.
        """

        async with toolkit.services() as services:
            return (await services.plan.from_findings(FindingCommit(target_id=target_id, scan_id=scan_id, goal=goal, conversation_id=conversation_id))).model_dump(mode='json')

    @toolkit.tool('plan_commit', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_commit(
        objectives:      ObjectivesArg,
        goal:            Annotated[Optional[str], Field(description='What the operation is for, in plain words.', max_length=4000)] = None,
        conversation_id: Annotated[Optional[int], Field(description='The agent conversation the plan is driven from.', ge=1)] = None,
        target_id:       Annotated[Optional[int], Field(description='The target the plan assesses.', ge=1)] = None,
    ) -> Dict[str, Any]:
        """
        Commit a new operation plan: a graph of bounded objectives whose
        edges are real prerequisites, not advice. The response carries the
        ready frontier — the objective keys you may dispatch now.

        An objective is ready when every objective in its blocked_by has
        completed, at least one objective in each any_of group has
        completed, and each required fact holds (its producer completed and
        its evidence is recorded). The graph is refused if an id is
        duplicated or unknown, a prerequisite forms a cycle, or a required
        fact is produced by no objective.

        Returns:
            The plan with its objectives, facts and "ready" frontier.
        """

        async with toolkit.services() as services:
            return (await services.plan.create(PlanCommit(objectives=objectives, goal=goal, conversation_id=conversation_id, target_id=target_id))).model_dump(mode='json')

    @toolkit.tool('plan_replan', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_replan(
        plan_id:           PlanId,
        objectives:        ObjectivesArg,
        expected_revision: Revision,
        goal:              Annotated[Optional[str], Field(description='Change what the operation is for; omitted, it is left as it was.', max_length=4000)] = None,
    ) -> Dict[str, Any]:
        """
        Re-commit a plan's graph as the operation learns. You may rework
        pending or blocked objectives and add new ones, but objectives that
        are already active, completed or cancelled must be carried through
        unchanged — a replan cannot silently rewrite or drop work under way.

        Fails with "conflict" if the plan moved on since expected_revision,
        and with "invalid_state" if it would rewrite or drop work under way.

        Returns:
            The plan as it is now, with a bumped revision.
        """

        async with toolkit.services() as services:
            return (await services.plan.replan(plan_id, PlanCommit(objectives=objectives, goal=goal, expected_revision=expected_revision))).model_dump(mode='json')

    @toolkit.tool('plan_list', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_list(
        conversation_id: Annotated[Optional[int], Field(description='Only plans of this conversation.', ge=1)] = None,
        target_id:       Annotated[Optional[int], Field(description='Only plans of this target.', ge=1)] = None,
    ) -> List[Dict[str, Any]]:
        """
        List operation plans, newest first.

        Returns:
            [Plan] each with its objectives, facts and ready frontier.
        """

        async with toolkit.services() as services:
            return [plan.model_dump(mode='json') for plan in await services.plan.list(conversation_id, target_id)]

    @toolkit.tool('plan_get', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_get(plan_id: PlanId) -> Dict[str, Any]:
        """
        One plan: its objectives, the facts recorded so far, and the ready
        frontier you may dispatch now. Read it before advancing the plan,
        to use its current revision.

        Returns:
            The plan with its "revision", objectives, facts and "ready".
        """

        async with toolkit.services() as services:
            return (await services.plan.get(plan_id)).model_dump(mode='json')

    @toolkit.tool('plan_frontier', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_frontier(plan_id: PlanId) -> Dict[str, Any]:
        """
        The ready frontier in dispatch order: the objectives you may run
        now, highest priority first, each with a bounded brief — the won
        state it starts with (inputs: fact id to evidence path), the facts
        it should produce, and the outcomes it may complete with.

        Read this to decide what to work on next and with what context.

        Returns:
            {plan_id, revision, ready: [brief]}.
        """

        async with toolkit.services() as services:
            return (await services.plan.frontier(plan_id)).model_dump(mode='json')

    @toolkit.tool('plan_dispatch', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_dispatch(plan_id: PlanId, expected_revision: Revision) -> Dict[str, Any]:
        """
        Dispatch the next ready objective: the highest-priority objective
        whose prerequisites all hold is marked active and returned with its
        brief. Carry it out inside the engagement rules, then report back
        with plan_advance (completed, with a typed outcome and evidence).

        Being ready never grants scope or authorization — every request you
        send still goes through the engagement gate. Fails with "conflict"
        on a stale revision and "invalid_state" if nothing is ready.

        Returns:
            {brief, plan}.
        """

        async with toolkit.services() as services:
            return (await services.plan.dispatch(plan_id, DispatchRequest(expected_revision=expected_revision))).model_dump(mode='json')

    @toolkit.tool('plan_attack_paths', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_attack_paths(plan_id: PlanId) -> Dict[str, Any]:
        """
        The attack paths the plan composes: chains of two or more proven
        objectives (findings or objectives met) linked by a fact one carried
        to the next, or by an explicit prerequisite — longest first. Each
        link carries its evidence and the facts it received, which is how a
        chain such as SQL injection -> extracted credentials -> authenticated
        IDOR is shown composing into a higher-severity outcome.

        Returns:
            {plan_id, paths: [{length, terminal, links: [{objective, title,
            outcome, evidence_path, via_facts}]}]}.
        """

        async with toolkit.services() as services:
            return (await services.plan.attack_paths(plan_id)).model_dump(mode='json')

    @toolkit.tool('plan_capacity', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_capacity(
        plan_id:        PlanId,
        max_active:     Annotated[int, Field(description='The most objectives allowed in flight at once.', ge=1, le=64)] = 1,
        request_budget: Annotated[Optional[int], Field(description='A shared request budget to divide evenly among the concurrent lines.', ge=0)] = None,
    ) -> Dict[str, Any]:
        """
        What the plan may dispatch now, for running more than one line of
        work at once. The ready frontier is independent — nothing in it waits
        on another — so its objectives are parallel-safe. Returns the free
        concurrency slots, the ready objectives that fill them in dispatch
        order, and, when you pass request_budget, each concurrent line's even
        share of it, so one line cannot starve the rest. It accounts only;
        every dispatched request still passes the engagement gate.

        Returns:
            {plan_id, active, max_active, slots, dispatchable, lanes,
            per_objective_requests}.
        """

        async with toolkit.services() as services:
            return (await services.plan.capacity(plan_id, max_active=max_active, request_budget=request_budget)).model_dump(mode='json')

    @toolkit.tool('plan_progress', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_progress(plan_id: PlanId) -> Dict[str, Any]:
        """
        Where the plan stands — the finish gate to read between dispatches.
        Returns counts by status, the ordered ready frontier, and a single
        state word to act on: "ready" (dispatch the frontier), "active"
        (work in flight), "stuck" (nothing ready or running but work
        remains — replan or escalate), "won" (done, with a proof), "done"
        (all objectives final, none proven) or "empty". Each remaining
        objective that is in the way is listed with what it waits on, so you
        know what to produce or replan next.

        Returns:
            {plan_id, total, pending, active, blocked, completed, cancelled,
            proven, ready, done, won, stuck, state, blockers:[{objective,
            title, status, reason}]}.
        """

        async with toolkit.services() as services:
            return (await services.plan.progress(plan_id)).model_dump(mode='json')

    @toolkit.tool('plan_coverage', requires=(Resource.ENGAGEMENT, Action.READ), read_only=True)
    async def plan_coverage(plan_id: PlanId) -> Dict[str, Any]:
        """
        Kill-chain coverage of the plan: the MITRE ATT&CK tactics in
        kill-chain order, each marked proven, attempted, planned or absent
        from the objectives (an objective's phase names its tactic, e.g.
        "initial-access", "privilege-escalation", "lateral-movement"). Use
        it to see which phases of the engagement are proven and which are
        still gaps, and to pick what to plan next.

        Returns:
            {plan_id, tactics: [{tactic, title, status, total, proven,
            attempted, pending, objectives}], untagged}.
        """

        async with toolkit.services() as services:
            return (await services.plan.coverage(plan_id)).model_dump(mode='json')

    @toolkit.tool('plan_advance', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_advance(
        plan_id:           PlanId,
        objective:         Annotated[str, Field(description='The key of the objective to move.', min_length=1, max_length=80)],
        status:            Annotated[Status, Field(description='Where to move it: "active" to dispatch a ready objective, "completed" to finish it, "blocked" to set it aside, or "cancelled".')],
        expected_revision: Revision,
        outcome:           Annotated[Optional[Outcome], Field(description='Required to complete: "finding", "no-finding" or "objective-met".')] = None,
        evidence_path:     Annotated[Optional[str], Field(description='Where the evidence is kept; required when the outcome is a finding or an objective met.', max_length=4096)] = None,
        blocked_reason:    Annotated[Optional[str], Field(description='Why it is blocked; required when blocking.', max_length=2000)] = None,
    ) -> Dict[str, Any]:
        """
        Move one objective along. Dispatch a ready objective ("active"),
        record a typed outcome and its evidence when it is done
        ("completed"), set one aside with a reason ("blocked"), or drop it
        ("cancelled"). Completing an objective may unblock its dependents;
        the response shows the new ready frontier.

        Fails with "conflict" on a stale revision, "invalid_state" if the
        move is not allowed from the objective's current status (for
        example dispatching one whose prerequisites are not met), and
        "invalid_value" if a completion lacks an outcome or a block a reason.

        Returns:
            The plan as it is now.
        """

        async with toolkit.services() as services:
            return (await services.plan.update_objective(plan_id, objective, ObjectiveUpdate(status=status, outcome=outcome, evidence_path=evidence_path, blocked_reason=blocked_reason, expected_revision=expected_revision))).model_dump(mode='json')

    @toolkit.tool('plan_record_fact', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_record_fact(
        plan_id:           PlanId,
        fact:              Annotated[str, Field(description='The fact id, unique within the plan; some objectives list it in their required_fact_ids.', min_length=1, max_length=80)],
        producer:          Annotated[str, Field(description='The completed objective that produced it; it must declare the fact in its produces_fact_ids.', min_length=1, max_length=80)],
        evidence_path:     Annotated[str, Field(description='Where the evidence for the fact is kept.', min_length=1, max_length=4096)],
        expected_revision: Revision,
    ) -> Dict[str, Any]:
        """
        Record a fact a completed objective produced, backed by evidence.
        It may unblock objectives that required it; the response shows the
        new ready frontier.

        Fails with "conflict" on a stale revision, "invalid_value" if the
        producer does not declare the fact, and "invalid_state" if the
        producer has not completed or the fact is already recorded.

        Returns:
            The plan as it is now.
        """

        async with toolkit.services() as services:
            return (await services.plan.record_fact(plan_id, FactRecord(fact_key=fact, producer_key=producer, evidence_path=evidence_path, expected_revision=expected_revision))).model_dump(mode='json')

    @toolkit.tool('plan_revoke_fact', requires=(Resource.TESTING, Action.EXECUTE))
    async def plan_revoke_fact(
        plan_id:           PlanId,
        fact:              Annotated[str, Field(description='The fact id to withdraw.', min_length=1, max_length=80)],
        reason:            Annotated[str, Field(description='Why the fact no longer holds.', min_length=1, max_length=2000)],
        expected_revision: Revision,
    ) -> Dict[str, Any]:
        """
        Withdraw a fact that no longer holds. Every objective that depended
        on it and kept no other route becomes blocked, transitively,
        including work that had already completed on the strength of it.

        Fails with "conflict" on a stale revision and "invalid_state" if
        the fact is already revoked.

        Returns:
            The plan as it is now.
        """

        async with toolkit.services() as services:
            return (await services.plan.revoke_fact(plan_id, fact, FactRevoke(reason=reason, expected_revision=expected_revision))).model_dump(mode='json')
