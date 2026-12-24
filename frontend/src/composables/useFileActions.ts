/**
 * What the File Explorer does for a file's menu, buttons and keys:
 * open it, open its note in Notes, bookmark, duplicate, download, copy
 * its note link, id or checksum, attach it to the agent conversation or
 * as evidence (in the inspector), archive, trash, restore and delete for
 * good. Rename and the confirmation of a final delete stay in the row
 * that asked, so they happen in place.
 */

import { useRouter } from 'vue-router'
import type { ResearchFile } from '@/api/fileTypes'
import { t } from '@/i18n'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useFilesStore } from '@/stores/files'
import { useUiStore } from '@/stores/ui'
import { contentUrl } from '@/utils/files/kinds'
import type { FileAction } from '@/utils/menus/file'

export function useFileActions() {
  const files = useFilesStore()
  const ui = useUiStore()
  const router = useRouter()
  const shared = useObjectMenu()

  async function copy(text: string, message: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text)
      ui.notify(message)
    } catch (error) {
      ui.fail(error)
    }
  }

  function download(file: ResearchFile): void {
    const link = document.createElement('a')

    link.href = contentUrl(file.id)
    link.download = file.name
    link.rel = 'noopener'
    link.click()
  }

  /**
   * The ids an action applies to: the selection when the file is part of it.
   */
  function targets(file: ResearchFile): number[] {
    return files.selected.has(file.id) && files.selected.size > 1 ? [...files.selected] : [file.id]
  }

  /**
   * Run an action; `rename` and `purge` are left to the caller and return false.
   */
  function run(action: FileAction, file: ResearchFile): boolean {
    switch (action) {
      case 'open':      void files.open(file.id); return true
      case 'notes':     void router.push({ path: '/notes', query: { note: String(file.note_id) } }); return true
      case 'pin':       void files.update(file.id, { pinned: true }, t('files.done.pinned')); return true
      case 'unpin':     void files.update(file.id, { pinned: false }, t('files.done.unpinned')); return true
      case 'duplicate': void files.duplicate(file.id); return true
      case 'redact': void files.redactedCopy(file.id); return true
      case 'download':  download(file); return true
      case 'link':      void shared.copyLink('file', file.id); return true
      case 'copyId':    void copy(`file:${file.id}`, t('files.done.copiedId')); return true
      case 'attach':    shared.attach('file', file.id, file.name); return true
      case 'evidence':  void files.pickEvidence(file.id); return true
      case 'copyHash':  void copy(file.sha256, t('files.done.copiedHash')); return true
      case 'archive':   void files.archive(targets(file), true); return true
      case 'unarchive': void files.archive(targets(file), false); return true
      case 'trash':     void files.trash(targets(file)); return true
      case 'restore':   void files.restore(targets(file)); return true
      default:          return false
    }
  }

  return { run, download, targets }
}
