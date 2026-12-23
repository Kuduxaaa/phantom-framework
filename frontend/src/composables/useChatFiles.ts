/**
 * Files put into the conversation from the computer, through the
 * composer's + menu, a drop or a paste. Each becomes a file of the vault,
 * in the Attachments folder when there is one, so it shows in Files like
 * any other, and is attached to the draft as a reference chip. The
 * upload keeps the draft it started from, even if another conversation
 * is opened meanwhile.
 */

import { ref } from 'vue'
import { filesApi } from '@/api/resources'
import type { VaultFile } from '@/api/fileTypes'
import { t, tn } from '@/i18n'
import { useAgentComposerStore } from '@/stores/agentComposer'
import { useNoteFoldersStore } from '@/stores/noteFolders'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

const FOLDER = 'attachments'

export function useChatFiles() {
  const composer = useAgentComposerStore()
  const folders = useNoteFoldersStore()
  const vaults = useVaultsStore()
  const ui = useUiStore()

  const uploading = ref<string[]>([])

  async function folderId(): Promise<number | null> {
    if (!folders.folders.length) {
      await folders.load()
    }

    return folders.folders.find((folder) => folder.parent_id === null && folder.name.toLowerCase() === FOLDER)?.id ?? null
  }

  /**
   * Upload files into the vault and attach them to the open draft.
   */
  async function add(files: File[]): Promise<void> {
    const vaultId = vaults.activeId

    if (!files.length) {
      return
    }

    if (vaultId === null) {
      ui.notify(t('files.errors.noVault'), 'danger')

      return
    }

    const at = composer.key
    const saved: VaultFile[] = []

    uploading.value = [...uploading.value, ...files.map((file) => file.name)]

    const folder = await folderId()

    for (const file of files) {
      try {
        const made = await filesApi.upload(vaultId, file, file.name, folder)

        saved.push(made)
        composer.attach([{ kind: 'file', id: made.id, label: made.name, uploaded: true }], at)
      } catch (error) {
        ui.fail(error)
      } finally {
        const index = uploading.value.indexOf(file.name)

        uploading.value = uploading.value.filter((_name, position) => position !== index)
      }
    }

    const unreadable = saved.filter((file) => file.kind !== 'text' && file.kind !== 'markdown')

    if (unreadable.length) {
      ui.notify(tn('agent.toasts.filesUnread', unreadable.length))
    }
  }

  return { uploading, add }
}
