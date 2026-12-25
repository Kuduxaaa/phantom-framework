/**
 * The pages that are only there once they are set up. Programs needs a
 * bug bounty account, connected in Settings; until then it is in no menu
 * and its address leads to Settings. The answer is remembered on this
 * machine, so the menu does not jump while the accounts are read.
 */

import { useLocalStorage } from '@vueuse/core'

export const programsConnected = useLocalStorage<boolean>('phantom.programs.connected', false)

/**
 * Whether a page belongs in the menus.
 */
export function isSetUp(id: string): boolean {
  return id !== 'programs' || programsConnected.value
}
