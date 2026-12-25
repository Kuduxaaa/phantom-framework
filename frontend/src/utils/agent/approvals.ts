/**
 * What an approval card shows: the operation in the agent's words, what
 * it touches, the grant it relies on in plain words, and whether the
 * user can still decide (`docs/agents/bridge-protocol.md#approvals`).
 */

import type { Approval, ApprovalState, BridgeRef } from '@/api/bridgeTypes'
import { type MessageKey, t } from '@/i18n'
import { formatNumber } from '@/i18n/format'
import { RESOURCE_LABELS, type ResourceKey } from '@/utils/connections/grants'

export interface ApprovalCard {
  id:         number
  operation:  string
  resources:  BridgeRef[]
  grant:      string | null
  reason:     string | null
  state:      ApprovalState
  stateLabel: string
  actionable: boolean
  expires:    string | null
  note:       string | null
}

const STATE_LABELS: Record<ApprovalState, MessageKey> = {
  pending:  'agent.approval.states.pending',
  approved: 'agent.approval.states.approved',
  denied:   'agent.approval.states.denied',
  expired:  'agent.approval.states.expired',
}

const ACTION_LABELS: Record<string, MessageKey> = {
  read:    'agent.approval.actions.read',
  create:  'agent.approval.actions.create',
  update:  'agent.approval.actions.update',
  delete:  'agent.approval.actions.delete',
  export:  'agent.approval.actions.export',
  execute: 'agent.approval.actions.execute',
}

/**
 * A grant (`testing.execute`) in words: "Active testing · run".
 */
export function grantLabel(grant: string | null): string | null {
  if (!grant) {
    return null
  }

  const [resource, action] = grant.split('.')
  const label = RESOURCE_LABELS[resource as ResourceKey]?.label ?? resource

  const verb = action ? ACTION_LABELS[action] : undefined

  return action ? t('agent.approval.grantLine', { resource: label ?? resource ?? '', action: verb ? t(verb) : action }) : label ?? grant
}

/**
 * Time left before a pending request expires, in short words.
 */
export function expiresIn(expiresAt: string | null, now: number): string | null {
  if (!expiresAt) {
    return null
  }

  const seconds = Math.round((Date.parse(expiresAt) - now) / 1000)

  if (Number.isNaN(seconds)) {
    return null
  }

  if (seconds <= 0) {
    return t('agent.approval.expiring')
  }

  if (seconds < 90) {
    return t('agent.approval.expiresSeconds', { n: formatNumber(seconds) })
  }

  const minutes = Math.round(seconds / 60)

  return minutes < 90 ? t('agent.approval.expiresMinutes', { n: formatNumber(minutes) }) : t('agent.approval.expiresHours', { n: formatNumber(Math.round(minutes / 60)) })
}

/**
 * The card of an approval request.
 *
 * Args:
 *     approval: The request as the Bridge returns it.
 *     now: Current time in milliseconds.
 */
export function approvalCard(approval: Approval, now: number = Date.now()): ApprovalCard {
  const pending = approval.state === 'pending'

  return {
    id:         approval.id,
    operation:  approval.operation,
    resources:  approval.resources,
    grant:      grantLabel(approval.grant),
    reason:     approval.reason?.trim() || null,
    state:      approval.state,
    stateLabel: t(STATE_LABELS[approval.state]),
    actionable: pending,
    expires:    pending ? expiresIn(approval.expires_at, now) : null,
    note:       approval.note?.trim() || null,
  }
}

/**
 * What a request would change: the call's arguments when the reason is
 * a provider's "<agent> asks to run <tool> with <json>", the reason in
 * words otherwise.
 */
export function approvalChange(reason: string | null): { args: string | null; text: string | null } {
  if (!reason) {
    return { args: null, text: null }
  }

  const match = /\sasks to run \S+ with (\{[\s\S]*\})\s*$/.exec(reason)

  if (match && match[1] !== '{}') {
    return { args: match[1]!, text: null }
  }

  return { args: null, text: match ? null : reason }
}

/**
 * A call's arguments on one line: `title: Checklist · tags: [2]`, a
 * request starting with its method and URL whatever order they came in.
 * Lists and objects show only their size. Null when there is nothing to
 * show.
 */
export function argumentLine(args: string | null): string | null {
  if (!args) return null

  try {
    const size = (value: unknown) => (Array.isArray(value) ? `[${value.length}]` : value !== null && typeof value === 'object' ? '{…}' : String(value))

    const { method, url, ...rest } = JSON.parse(args) as Record<string, unknown>
    const address = [method, url].filter((item) => typeof item === 'string' && item).join(' ')

    return [address, ...Object.entries(rest).map(([key, value]) => `${key}: ${size(value)}`)].filter(Boolean).join(' · ').replace(/\s+/g, ' ') || null
  } catch {
    return args
  }
}

/**
 * The scope an approved call would act in, in one line: the workspace's name
 * and its in-scope and out-of-scope patterns (the first few, then how
 * many more). A scope that is off says so, and so does an empty one,
 * which authorises nothing.
 */
export function scopeSummary(workspace: { name: string; scope_enabled: boolean; scope_rules: { in: string[]; out: string[]; in_urls?: string[]; out_urls?: string[] } } | null | undefined): string | null {
  if (!workspace) return null
  if (!workspace.scope_enabled) return `${workspace.name} · scope is off`

  const included = [...workspace.scope_rules.in, ...(workspace.scope_rules.in_urls ?? [])]
  const excluded = [...workspace.scope_rules.out, ...(workspace.scope_rules.out_urls ?? [])]
  const list = (items: string[]) => (items.length > 3 ? `${items.slice(0, 3).join(', ')} +${items.length - 3}` : items.join(', '))

  if (!included.length) return `${workspace.name} · nothing in scope`

  return `${workspace.name} · in: ${list(included)}${excluded.length ? ` · out: ${list(excluded)}` : ''}`
}
