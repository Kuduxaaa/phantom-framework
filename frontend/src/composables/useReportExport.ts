/**
 * Export a report (or one of its snapshots) as Markdown, an HTML page or
 * a PDF through the browser's print dialog, under the export redaction
 * policy: credentials are masked unless the policy lets the user include
 * them and they chose to.
 *
 * The backend validates a live export first. A refusal with blocking
 * errors (409) is kept in `refusal` for the interface to show, with a
 * `retry` that exports anyway (`force=true`).
 *
 * `runPlugin` exports with a report format an enabled plugin adds; the
 * file is saved as the plugin made it (`docs/plugins/contracts.md`).
 */

import { computed, ref } from 'vue'
import { ApiError, fetchBlob, fetchText } from '@/api/http'
import type { PluginContribution } from '@/api/pluginTypes'
import type { ReportIssue, ReportSummary, ReportView, SnapshotSummary } from '@/api/reportTypes'
import { useRedactionStore } from '@/stores/redaction'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { filenameFrom, reportExportUrl, snapshotExportUrl } from '@/utils/reports/exportUrl'
import { refusalErrors } from '@/utils/reports/validation'

export type ReportExportKind = 'markdown' | 'html' | 'pdf' | 'docx'

export interface ExportRefusal {
  errors: ReportIssue[]
  retry:  () => Promise<void>
}

export interface ExportRequest {
  report:    ReportSummary
  view:      ReportView
  snapshot?: SnapshotSummary | null
  force?:    boolean
  flush?:    () => Promise<void>
}

const LABELS: Record<ReportExportKind, string> = { markdown: 'Markdown', html: 'HTML page', pdf: 'PDF', docx: 'Word document' }

export function useReportExport() {
  const redaction = useRedactionStore()
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const reveal = ref<boolean>(false)
  const busy = ref<boolean>(false)
  const refusal = ref<ExportRefusal | null>(null)

  const canReveal = computed<boolean>(() => (redaction.policy?.export.mode ?? 'redact') !== 'redact')

  function url(kind: ReportExportKind, request: ExportRequest): string {
    const format = kind === 'markdown' ? 'markdown' as const : kind === 'docx' ? 'docx' as const : 'html' as const
    const options = { format, view: request.view, reveal: reveal.value && canReveal.value, force: request.force }

    return request.snapshot ? snapshotExportUrl(request.report.id, request.snapshot.id, options) : reportExportUrl(request.report.id, options)
  }

  function download(blob: Blob, name: string): void {
    const href = URL.createObjectURL(blob)
    const link = document.createElement('a')

    link.href = href
    link.download = name
    link.rel = 'noopener'
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(href), 10_000)
  }

  function save(text: string, headers: Headers, kind: ReportExportKind): void {
    const type = kind === 'markdown' ? 'text/markdown;charset=utf-8' : 'text/html;charset=utf-8'
    const href = URL.createObjectURL(new Blob([text], { type }))
    const link = document.createElement('a')

    link.href = href
    link.download = filenameFrom(headers.get('content-disposition'), kind === 'markdown' ? 'report.md' : 'report.html')
    link.rel = 'noopener'
    link.click()
    window.setTimeout(() => URL.revokeObjectURL(href), 10_000)
  }

  /**
   * Print the exported page from a hidden frame that runs no script; the
   * print dialog saves it as PDF.
   */
  function print(html: string): void {
    const frame = document.createElement('iframe')

    frame.setAttribute('sandbox', 'allow-modals allow-same-origin')
    frame.setAttribute('aria-hidden', 'true')
    frame.style.cssText = 'position:fixed;width:0;height:0;border:0;opacity:0'
    frame.srcdoc = html
    frame.addEventListener('load', () => {
      frame.contentWindow?.print()
      window.setTimeout(() => frame.remove(), 60_000)
    }, { once: true })

    document.body.appendChild(frame)
  }

  async function run(kind: ReportExportKind, request: ExportRequest): Promise<void> {
    if (!workspace.ready || busy.value) {
      return
    }

    busy.value = true
    refusal.value = null

    try {
      await request.flush?.()
      await redaction.ensure()

      let headers: Headers

      if (kind === 'docx') {
        const result = await fetchBlob(url(kind, request))

        headers = result.headers
        download(result.blob, filenameFrom(headers.get('content-disposition'), 'report.docx'))
      } else {
        const result = await fetchText(url(kind, request))

        headers = result.headers

        if (kind === 'pdf') {
          print(result.text)
        } else {
          save(result.text, headers, kind)
        }
      }

      const masked = headers.get('x-phantom-redacted') === 'true'
      const checksum = (headers.get('x-phantom-checksum') ?? '').slice(0, 8)

      ui.notify(`${kind === 'pdf' ? 'Printing' : 'Exported'} ${LABELS[kind]}${request.snapshot ? ` of snapshot ${request.snapshot.number}` : ''}${masked ? ', known credentials masked' : ''}${checksum ? ` · ${checksum}` : ''}`)
    } catch (failure) {
      const errors = failure instanceof ApiError && failure.status === 409 ? refusalErrors(failure.details) : null

      if (errors) {
        refusal.value = { errors, retry: () => run(kind, { ...request, force: true }) }
      } else {
        ui.fail(failure)
      }
    } finally {
      busy.value = false
    }
  }

  async function runPlugin(format: PluginContribution, request: ExportRequest): Promise<void> {
    if (!workspace.ready || busy.value) {
      return
    }

    busy.value = true
    refusal.value = null

    try {
      await request.flush?.()
      await redaction.ensure()

      const options = { format: 'markdown' as const, view: request.view, reveal: reveal.value && canReveal.value, force: request.force, plugin: { plugin: format.plugin, id: format.id } }
      const url = request.snapshot ? snapshotExportUrl(request.report.id, request.snapshot.id, options) : reportExportUrl(request.report.id, options)
      const { blob, headers } = await fetchBlob(url)
      const href = URL.createObjectURL(blob)
      const link = document.createElement('a')

      link.href = href
      link.download = filenameFrom(headers.get('content-disposition'), `report.${format.extension ?? 'bin'}`)
      link.rel = 'noopener'
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(href), 10_000)

      ui.notify(`Exported ${format.label} with ${format.plugin_name}${headers.get('x-phantom-redacted') === 'true' ? ', known credentials masked' : ''}`)
    } catch (failure) {
      const errors = failure instanceof ApiError && failure.status === 409 ? refusalErrors(failure.details) : null

      if (errors) {
        refusal.value = { errors, retry: () => runPlugin(format, { ...request, force: true }) }
      } else {
        ui.fail(failure)
      }
    } finally {
      busy.value = false
    }
  }

  return { reveal, busy, refusal, canReveal, run, runPlugin, ensurePolicy: () => redaction.ensure() }
}
