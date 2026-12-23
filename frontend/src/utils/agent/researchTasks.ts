/**
 * Ready research tasks for the agent: triage or verify a finding, write
 * its report or its fix, explain a request, look for problems in it, try
 * it as another user, draft a report, summarise the research
 * (`docs/agents/ai-evaluation.md`, Research tasks).
 *
 * Each builds what the composer receives: the object as a reference, the
 * built-in skill that holds the method, and an instruction that asks for
 * evidence-linked output (citations as `[[kind:id]]`, observation before
 * inference, unverified claims marked). Nothing is sent: the user reads
 * the draft, changes it if they want, and sends it.
 */

import type { AttachedRef } from '@/utils/agent/refs'

export interface TaskDraft {
  refs: AttachedRef[]
  text: string
}

const EVIDENCE = 'Cite every object you rely on as [[kind:id]], say what the evidence shows before what you infer, and mark anything you did not verify.'

function skill(id: string, label: string): AttachedRef {
  return { kind: 'skill', id, label }
}

/**
 * Triage a finding: is it real, how severe, what is missing.
 */
export function triageDraft(finding: { id: number; title: string }): TaskDraft {
  return {
    refs: [{ kind: 'finding', id: finding.id, label: finding.title }, skill('finding-validation', 'Finding validation'), skill('severity-assessment', 'Severity assessment')],
    text: `Triage [[finding:${finding.id}]]. Read it and the requests it rests on, then give a verdict (confirmed, needs more evidence, or false positive) with your confidence, the severity you would assign and why, and the evidence still missing. ${EVIDENCE}`,
  }
}

/**
 * Explain a captured request and response.
 */
export function explainDraft(flow: { id: number; label: string }): TaskDraft {
  return {
    refs: [{ kind: 'flow', id: flow.id, label: flow.label }],
    text: `Explain [[flow:${flow.id}]]: what the request does, what the response tells us, which parameters, headers or tokens matter for security testing, and what you would test next within scope. ${EVIDENCE}`,
  }
}

/**
 * Reproduce a finding with the smallest harmless request.
 */
export function verifyDraft(finding: { id: number; title: string }): TaskDraft {
  return {
    refs: [{ kind: 'finding', id: finding.id, label: finding.title }, skill('finding-validation', 'Finding validation')],
    text: `Check whether [[finding:${finding.id}]] still happens. Repeat it with the smallest harmless request that would prove it, stay in scope, and change no data. Compare the new response with the recorded evidence, then say: still there, gone, or not certain, and why. Do not change the finding's status. ${EVIDENCE}`,
  }
}

/**
 * Write the report of one finding.
 */
export function findingReportDraft(finding: { id: number; title: string }): TaskDraft {
  return {
    refs: [{ kind: 'finding', id: finding.id, label: finding.title }, skill('professional-reporting', 'Professional reporting')],
    text: `Write a report draft for [[finding:${finding.id}]]: a clear title, a short summary, steps to reproduce taken from the recorded requests, the impact the evidence supports, and how to fix it. Leave secrets out and do not send it anywhere. ${EVIDENCE}`,
  }
}

/**
 * Explain how to fix a finding.
 */
export function fixDraft(finding: { id: number; title: string }): TaskDraft {
  return {
    refs: [{ kind: 'finding', id: finding.id, label: finding.title }, skill('remediation-guidance', 'Remediation guidance')],
    text: `Explain how to fix [[finding:${finding.id}]]: the root cause, the change a developer should make, and how to check that the fix works. ${EVIDENCE}`,
  }
}

/**
 * Look for security problems in one exchange, from what is recorded.
 */
export function inspectDraft(flow: { id: number; label: string }): TaskDraft {
  return {
    refs: [{ kind: 'flow', id: flow.id, label: flow.label }],
    text: `Look for security problems in [[flow:${flow.id}]], using only what is recorded: do not send requests. List what is worth testing, most promising first, with the reason and the exact request you would send for each. ${EVIDENCE}`,
  }
}

/**
 * Try a request as another user, to test access control.
 */
export function otherUserDraft(flow: { id: number; label: string }): TaskDraft {
  return {
    refs: [{ kind: 'flow', id: flow.id, label: flow.label }, skill('authorization-and-scope-validation', 'Authorization and scope validation')],
    text: `Test access control on [[flow:${flow.id}]]. First check that the host is in scope and find a recorded session of a second user; if there is none, stop and ask me for one. Then send the same request as that user and with no session, and compare the three responses. Only repeat it if it reads data; if it would change something, ask me first. ${EVIDENCE}`,
  }
}

/**
 * Draft a report's empty sections from its findings and evidence.
 */
export function draftReportDraft(report: { id: number; title: string }): TaskDraft {
  return {
    refs: [{ kind: 'report', id: report.id, label: report.title }, skill('professional-reporting', 'Professional reporting')],
    text: `Draft the empty or thin sections of [[report:${report.id}]] from its findings and their evidence, as proposed section updates I can review. Do not change findings or the report's status. ${EVIDENCE}`,
  }
}

/**
 * Summarise the research of the vault.
 */
export function summariseDraft(vault: { id: number; name: string }): TaskDraft {
  return {
    refs: [{ kind: 'vault', id: vault.id, label: vault.name }, skill('research-memory', 'Research memory')],
    text: `Summarise the research here: the findings by severity and state, what was tested and what was not, open questions, and the most promising next steps within scope. ${EVIDENCE}`,
  }
}

/**
 * Build a workflow from the user's own words.
 */
export function workflowDraft(wish: string): TaskDraft {
  return {
    refs: [],
    text: `${wish.trim()}

Build a workflow for this from the steps Phantom has. Then tell me in one or two plain sentences when it starts and what it does, and say so if a part of it cannot be done.`,
  }
}
