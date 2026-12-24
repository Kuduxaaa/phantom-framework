/**
 * Actions on a report from its sidebar row, which need not be the open
 * one: rename, move through review without validation (submit, back to
 * draft, reopen) and delete. The open report goes through the store so
 * the studio stays current; another report goes straight to the API and
 * the list is reloaded.
 */

import { reportsApi } from '@/api/resources'
import type { ReportStatus, ReportSummary } from '@/api/reportTypes'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'

const MOVED: Record<ReportStatus, string> = {
  draft:     'Back to draft',
  in_review: 'Submitted for review',
  final:     'Finalized',
}

export function useReportRowActions() {
  const reports = useReportsStore()
  const ui = useUiStore()

  function isOpen(report: ReportSummary): boolean {
    return reports.active?.id === report.id
  }

  async function rename(report: ReportSummary, title: string): Promise<void> {
    const next = title.trim()

    if (!next || next === report.title) {
      return
    }

    try {
      if (isOpen(report)) {
        await reports.update({ title: next })
      } else {
        await reportsApi.update(report.id, { title: next })
        await reports.load()
      }

      ui.notify(`Renamed to ${next}`)
    } catch (failure) {
      ui.fail(failure)
    }
  }

  async function move(report: ReportSummary, status: ReportStatus): Promise<void> {
    try {
      if (isOpen(report)) {
        await reports.setStatus(status)
      } else {
        await reportsApi.status(report.id, status)
        await reports.load()
      }

      ui.notify(`${report.title}: ${MOVED[status].toLowerCase()}`)
    } catch (failure) {
      ui.fail(failure)
    }
  }

  async function remove(report: ReportSummary): Promise<boolean> {
    try {
      await reports.remove(report.id)
      ui.notify(`Deleted ${report.title}`)

      return true
    } catch (failure) {
      ui.fail(failure)

      return false
    }
  }

  return { rename, move, remove }
}
