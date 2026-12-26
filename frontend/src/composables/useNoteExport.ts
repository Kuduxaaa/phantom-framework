/**
 * Export a note as Markdown, an HTML page or a PDF (through the browser's
 * print dialog), or every note as a zip, under the export redaction
 * policy. HTML and PDF are rendered from the backend's Markdown export so
 * the policy applies to every format. Every export first shows the
 * credentials it would carry (the layout's export review) and runs only
 * when the user confirms. Shared by the header menu and the note list's
 * context menu.
 */

import { computed, ref } from 'vue'
import { API_BASE, fetchText, probe } from '@/api/http'
import type { NoteSummary } from '@/api/notesTypes'
import type { ExportReview } from '@/api/types'
import { useExportReviewStore } from '@/stores/exportReview'
import { useRedactionStore } from '@/stores/redaction'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { noteHtmlDocument, withoutFrontMatter } from '@/utils/notes/exportHtml'

export type NoteExportFormat = 'markdown' | 'html' | 'pdf' | 'zip'

export function useNoteExport() {
  const redaction = useRedactionStore()
  const workspace = useWorkspaceStore()
  const ui = useUiStore()

  const reviews = useExportReviewStore()
  const reveal = ref<boolean>(false)
  const busy = ref<boolean>(false)

  const canReveal = computed<boolean>(() => (redaction.policy?.export.mode ?? 'redact') !== 'redact')

  function url(note: NoteSummary | null): string {
    const path = note ? `${API_BASE}/notes/${note.id}/export` : `${API_BASE}/notes/export`

    return `${path}?portable=true&reveal=${reveal.value && canReveal.value}`
  }

  function stem(note: NoteSummary): string {
    return note.title.trim().replace(/[^\p{L}\p{N}._-]+/gu, '-').replace(/^-+|-+$/g, '').slice(0, 80) || 'note'
  }

  function download(href: string, name = ''): void {
    const link = document.createElement('a')

    link.href = href
    link.download = name
    link.rel = 'noopener'
    link.click()
  }

  async function htmlDocument(note: NoteSummary): Promise<string> {
    const { text } = await fetchText(url(note))
    const meta = `${workspace.current?.name ?? 'Phantom'} · exported ${new Date().toLocaleDateString()}`

    return noteHtmlDocument(note.title, withoutFrontMatter(text), meta)
  }

  async function markdown(note: NoteSummary | null): Promise<void> {
    const headers = await probe(url(note))

    download(url(note))
    ui.notify(`${note ? 'Exporting Markdown' : 'Exporting every note'}${headers.get('x-phantom-redacted') === 'true' ? ', known credentials masked' : ''}`)
  }

  async function html(note: NoteSummary): Promise<void> {
    const href = URL.createObjectURL(new Blob([await htmlDocument(note)], { type: 'text/html;charset=utf-8' }))

    download(href, `${stem(note)}.html`)
    window.setTimeout(() => URL.revokeObjectURL(href), 10_000)
    ui.notify('Exporting HTML')
  }

  /**
   * Print the rendered note from a hidden, script-free frame; the print
   * dialog saves it as PDF.
   */
  async function pdf(note: NoteSummary): Promise<void> {
    const frame = document.createElement('iframe')

    frame.setAttribute('sandbox', 'allow-modals allow-same-origin')
    frame.style.cssText = 'position:fixed;width:0;height:0;border:0;opacity:0'
    frame.srcdoc = await htmlDocument(note)
    frame.addEventListener('load', () => {
      frame.contentWindow?.print()
      window.setTimeout(() => frame.remove(), 60_000)
    }, { once: true })

    document.body.appendChild(frame)
  }

  async function loadReview(note: NoteSummary | null): Promise<ExportReview> {
    const path = `${API_BASE}/notes/export/review`
    const { text } = await fetchText(note ? `${path}?ids=${note.id}` : path)

    return JSON.parse(text) as ExportReview
  }

  /**
   * Review, then run one export; `flush` saves pending edits first, so
   * the review reads what will be exported.
   */
  async function run(format: NoteExportFormat, note: NoteSummary | null, flush?: () => Promise<void>): Promise<void> {
    if (!workspace.ready || busy.value) {
      return
    }

    try {
      await flush?.()
    } catch (error) {
      ui.fail(error)
      return
    }

    const unmasked = reveal.value && canReveal.value

    reviews.request({
      description: `${note ? note.title : 'Every note'} as ${format === 'zip' || !note ? 'a ZIP of Markdown' : format.toUpperCase()}, ${unmasked ? 'as recorded' : 'with known credentials masked'}`,
      reveal:      unmasked,
      noun:        ['note', 'notes'],
      load:        () => loadReview(format === 'zip' ? null : note),
      confirm:     () => void perform(format, note),
    })
  }

  async function perform(format: NoteExportFormat, note: NoteSummary | null): Promise<void> {
    busy.value = true

    try {
      if (format === 'zip' || !note) {
        await markdown(null)
      } else if (format === 'markdown') {
        await markdown(note)
      } else if (format === 'html') {
        await html(note)
      } else {
        await pdf(note)
      }
    } catch (error) {
      ui.fail(error)
    } finally {
      busy.value = false
    }
  }

  return { reveal, busy, canReveal, run, ensurePolicy: () => redaction.ensure() }
}
