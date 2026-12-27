/**
 * UI store: command palette, dialogs and toasts.
 *
 * Dialogs are opened through this store so any entry point (a button, the
 * command palette, a shortcut) opens them the same way.
 */

import { defineStore } from 'pinia'
import { ref } from 'vue'
import { t } from '@/i18n'

export type DialogName = 'target' | 'scan' | 'rerun' | 'finding' | 'linkFinding' | 'signature' | 'tags' | 'shortcuts' | 'sourceCheck'

export interface DialogState {
  name: DialogName
  props: Record<string, unknown>
}

export interface Toast {
  id: number
  text: string
  tone: 'neutral' | 'danger'
}

const TOAST_MS = 4000

/** Time to read one character, so a long reason is not gone before it is read. */
const READ_MS = 70

export const useUiStore = defineStore('ui', () => {
  const paletteOpen = ref<boolean>(false)
  const dialog = ref<DialogState | null>(null)
  const toasts = ref<Toast[]>([])

  let nextToast = 1

  function openPalette(): void {
    paletteOpen.value = true
  }

  function closePalette(): void {
    paletteOpen.value = false
  }

  function togglePalette(): void {
    paletteOpen.value = !paletteOpen.value
  }

  /**
   * Open a dialog, replacing any open one.
   */
  function open(name: DialogName, props: Record<string, unknown> = {}): void {
    paletteOpen.value = false
    dialog.value = { name, props }
  }

  function close(): void {
    dialog.value = null
  }

  /**
   * Show a short confirmation or error message.
   */
  function notify(text: string, tone: Toast['tone'] = 'neutral'): void {
    const id = nextToast++

    toasts.value.push({ id, text, tone })
    window.setTimeout(() => dismiss(id), Math.max(TOAST_MS, text.length * READ_MS))
  }

  function dismiss(id: number): void {
    toasts.value = toasts.value.filter((toast) => toast.id !== id)
  }

  /**
   * Show an error from any thrown value.
   */
  function fail(error: unknown): void {
    notify(error instanceof Error ? error.message : t('common.messages.somethingWrong'), 'danger')
  }

  return {
    paletteOpen,
    dialog,
    toasts,
    openPalette,
    closePalette,
    togglePalette,
    open,
    close,
    notify,
    dismiss,
    fail,
  }
})
