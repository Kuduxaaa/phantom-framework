/**
 * Everything the target page derives from one target: its findings and
 * scans, the severity mix of the open ones, whether it can be opened in a browser, and
 * the actions that start or open research on it.
 */

import { computed, ref, type Ref } from 'vue'
import { useRouter } from 'vue-router'
import { findingsApi } from '@/api/resources'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import type { Target } from '@/types'
import { isOpenFinding } from '@/utils/findingView'
import { scannedSites } from '@/utils/scanView'

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

export type SeverityKey = (typeof SEVERITIES)[number]

/**
 * Human duration of a scan ("12.4s", "3m 20s", or a dash when unknown).
 */
export function formatDuration(seconds: number | null): string {
  if (seconds === null) {
    return '—'
  }

  if (seconds < 60) {
    return `${seconds.toFixed(1)}s`
  }

  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`
}

/**
 * The line under a target's name in the list: its own description when it
 * has one, otherwise the origins its scans reached. The name already shows
 * the host and the ports the scope covers, so a scanned origin is only
 * added here when there is no description, and never sits next to one where
 * a since-changed scope would make the two disagree.
 */
export function targetAbout(target: Pick<Target, 'status' | 'description'>, sites: string[]): string {
  if (target.status === 'ARCHIVED') return 'Archived'

  return target.description?.trim() || sites.join(', ')
}

/**
 * Browser URL for a target identifier, or null for wildcards.
 */
export function targetUrl(identifier: string, wildcard: boolean): string | null {
  if (wildcard || identifier.includes('*')) {
    return null
  }

  return /^https?:\/\//i.test(identifier) ? identifier : `https://${identifier}`
}

export function useTargetDetail(target: Ref<Target>) {
  const findings = useFindingsStore()
  const scans = useScansStore()
  const ui = useUiStore()
  const router = useRouter()

  const targetFindings = computed(() => findings.byTarget(target.value.id))

  const targetScans = computed(() =>
    scans.items
      .filter((scan) => scan.target_id === target.value.id)
      .sort((a, b) => b.created_at.getTime() - a.created_at.getTime()),
  )

  const mix = computed(() => {
    const open = targetFindings.value.filter(isOpenFinding)
    const total = open.length

    return SEVERITIES
      .map((sev) => {
        const count = open.filter((finding) => finding.severity.toLowerCase() === sev).length

        return { sev, count, share: total ? (count / total) * 100 : 0 }
      })
      .filter((part) => part.count > 0)
  })

  const sites = computed<string[]>(() => scannedSites(targetScans.value))

  const openUrl = computed<string | null>(() => sites.value[0] ?? targetUrl(target.value.identifier, target.value.is_wildcard))

  function openInBrowser(): void {
    if (openUrl.value) {
      window.open(openUrl.value, '_blank', 'noopener,noreferrer')
    }
  }

  function runScan(): void {
    ui.open('scan', { targetId: target.value.id })
  }

  function rescan(): void {
    const latest = targetScans.value[0]

    ui.open('scan', { targetId: target.value.id, engines: latest ? [...latest.engines] : [] })
  }

  function checkSource(): void {
    ui.open('sourceCheck', { targetId: target.value.id })
  }

  function openScan(id: number): void {
    void router.push(`/scans/${id}`)
  }

  function inspectFinding(id: number): void {
    findings.inspect(id)
  }

  const checking = ref<boolean>(false)

  /**
   * Compare the software versions seen here with known vulnerabilities.
   */
  async function checkVersions(): Promise<void> {
    checking.value = true

    try {
      const result = await findingsApi.checkVersions(target.value.id)
      const found = result.created ? `${result.created} new ${result.created === 1 ? 'finding' : 'findings'}. ` : result.existing ? 'Nothing new. ' : result.notes[0]?.startsWith('Checked') ? 'No known vulnerabilities. ' : ''

      ui.notify(`${found}${result.notes.join('. ')}`)

      if (result.created) {
        await findings.load()
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      checking.value = false
    }
  }

  return { checking, checkVersions, checkSource, targetFindings, targetScans, sites, mix, openUrl, openInBrowser, runScan, rescan, openScan, inspectFinding }
}
