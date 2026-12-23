/**
 * Findings of the active vault, with triage actions.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'
import { lower, toFinding, toFindingStatus } from '@/api/adapters'
import { realtime } from '@/api/realtime'
import { findingsApi } from '@/api/resources'
import type { Finding as FindingDto, Severity as ApiSeverity } from '@/api/types'
import type { Finding, FindingStatus, Severity } from '@/types'
import { useVaultsStore } from './vaults'

const SEVERITY_RANK: Record<Severity, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }

export interface FindingPatch {
  status?:        FindingStatus
  severity?:      Severity
  bounty_amount?: number | null
  title?:         string
  description?:   string | null
  remediation?:   string | null
  poc?:           string | null
  cvss_vector?:   string | null
  cvss_score?:    string | null
  severity_rationale?: string | null
  assignee?:      string | null
  confidence?:    'tentative' | 'firm' | 'certain'
  remediation_due?: string | null
}

export interface FindingInput {
  target_id: number
  title: string
  severity: Severity
  affected_url?: string | null
  description?: string | null
  poc?: string | null
}

/**
 * The message of a failed load, shown in place of the list.
 */
function reason(error: unknown): string {
  return error instanceof Error ? error.message : String(error)
}

export const useFindingsStore = defineStore('findings', () => {
  const vaults = useVaultsStore()

  const items = ref<Finding[]>([])
  const inspectedId = ref<number | null>(null)
  const loading = ref(false)
  const error = ref<string | null>(null)

  const inspected = computed<Finding | null>(() => items.value.find((finding) => finding.id === inspectedId.value) ?? null)

  let loadedVault: number | null = null

  /**
   * Load the active vault's list. Switching vaults clears it at once;
   * reloading the same vault (after a reconnect) keeps what is shown, and
   * the current selection, until fresh data arrives.
   */
  async function load(): Promise<void> {
    const vaultId = vaults.activeId

    if (vaultId !== loadedVault) {
      items.value = []
      inspectedId.value = null
      loadedVault = vaultId
    }

    if (vaultId === null) {
      return
    }

    loading.value = true

    try {
      const list = (await findingsApi.list(vaultId)).map(toFinding)

      if (vaultId === vaults.activeId) {
        items.value = list
        error.value = null

        if (inspectedId.value !== null && !list.some((finding) => finding.id === inspectedId.value)) {
          inspectedId.value = null
        }
      }
    } catch (failure) {
      error.value = reason(failure)

      throw failure
    } finally {
      loading.value = false
    }
  }

  function inspect(id: number | null): void {
    inspectedId.value = id
  }

  function byTarget(targetId: number): Finding[] {
    return items.value.filter((finding) => finding.target_id === targetId)
  }

  async function create(input: FindingInput): Promise<Finding> {
    const vaultId = requireVault()

    const finding = toFinding(
      await findingsApi.create(vaultId, {
        target_id:    input.target_id,
        title:        input.title,
        severity:     lower<ApiSeverity>(input.severity),
        affected_url: input.affected_url ?? null,
        description:  input.description ?? null,
        poc:          input.poc ?? null,
      }),
    )

    if (vaultId === vaults.activeId) {
      upsert(finding)
    }

    return finding
  }

  async function update(id: number, patch: FindingPatch): Promise<Finding> {
    const vaultId = requireVault()

    const finding = toFinding(
      await findingsApi.update(vaultId, id, {
        status:        patch.status ? toFindingStatus(patch.status) : undefined,
        severity:      patch.severity ? lower<ApiSeverity>(patch.severity) : undefined,
        bounty_amount: patch.bounty_amount,
        title:         patch.title,
        description:   patch.description,
        remediation:   patch.remediation,
        poc:           patch.poc,
        cvss_vector:   patch.cvss_vector,
        cvss_score:    patch.cvss_score,
        severity_rationale: patch.severity_rationale,
        assignee:      patch.assignee === null ? '' : patch.assignee,
        confidence:    patch.confidence,
        remediation_due: patch.remediation_due,
      }),
    )

    if (vaultId === vaults.activeId) {
      upsert(finding)
    }

    return finding
  }

  /**
   * Set one status or severity on many findings in one request, then
   * reload the list; resolves to how many were updated.
   */
  async function batch(ids: number[], patch: Pick<FindingPatch, 'status' | 'severity' | 'assignee'>): Promise<number> {
    const vaultId = requireVault()
    const result = await findingsApi.batch(vaultId, {
      ids,
      status:   patch.status ? toFindingStatus(patch.status) : undefined,
      severity: patch.severity ? lower<ApiSeverity>(patch.severity) : undefined,
      ...(patch.assignee !== undefined ? { assignee: patch.assignee ?? '' } : {}),
    })

    if (vaultId === vaults.activeId) {
      await load()
    }

    return result.updated
  }

  /**
   * Mark a finding as a duplicate of another, or take it out again; the
   * list reloads, since a merge can re-point other duplicates too.
   */
  async function merge(id: number, intoId: number): Promise<Finding> {
    const vaultId = requireVault()
    const finding = toFinding(await findingsApi.merge(vaultId, id, intoId))

    if (vaultId === vaults.activeId) {
      await load()
    }

    return finding
  }

  async function split(id: number): Promise<Finding> {
    const vaultId = requireVault()
    const finding = toFinding(await findingsApi.split(vaultId, id))

    if (vaultId === vaults.activeId) {
      upsert(finding)
    }

    return finding
  }

  /**
   * Accept a finding's risk until a date, or end the acceptance (null).
   */
  async function risk(id: number, input: { reason: string; approved_by: string; until: string } | null): Promise<Finding> {
    const vaultId = requireVault()
    const finding = toFinding(input ? await findingsApi.acceptRisk(vaultId, id, input) : await findingsApi.revokeRisk(vaultId, id))

    if (vaultId === vaults.activeId) {
      upsert(finding)
    }

    return finding
  }

  async function remove(id: number): Promise<void> {
    const vaultId = requireVault()

    await findingsApi.remove(vaultId, id)

    if (vaultId === vaults.activeId) {
      drop(id)
    }
  }

  function requireVault(): number {
    if (vaults.activeId === null) {
      throw new Error('The workspace is not ready yet')
    }

    return vaults.activeId
  }

  function upsert(finding: Finding): void {
    const index = items.value.findIndex((item) => item.id === finding.id)

    if (index === -1) {
      items.value.push(finding)
    } else {
      items.value[index] = finding
    }

    items.value.sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || b.id - a.id)
  }

  function drop(id: number): void {
    items.value = items.value.filter((finding) => finding.id !== id)

    if (inspectedId.value === id) {
      inspectedId.value = null
    }
  }

  function belongs(vaultId: number | null): boolean {
    return vaultId !== null && vaultId === vaults.activeId
  }

  realtime.on('finding.created', (m) => belongs(m.vault_id) && upsert(toFinding(m.data as FindingDto)))
  realtime.on('finding.updated', (m) => belongs(m.vault_id) && upsert(toFinding(m.data as FindingDto)))
  realtime.on('finding.deleted', (m) => belongs(m.vault_id) && drop((m.data as { id: number }).id))
  realtime.on('reconnected', () => void load())

  watch(() => vaults.activeId, load, { immediate: true })

  return { items, inspectedId, inspected, loading, error, load, inspect, byTarget, create, update, batch, merge, split, risk, remove }
})
