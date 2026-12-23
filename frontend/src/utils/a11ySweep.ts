/**
 * The accessibility sweep of the running app, for development builds
 * only (`window.phantomA11ySweep()` in the browser console).
 *
 * It opens every page in the dark and the light theme, then the command
 * palette and every create dialog, waits for each to settle, and runs
 * axe-core over the whole document, colour contrast included (a real
 * browser computes it, unlike the unit suite). It returns one line per
 * page, theme and state with the rules it broke, or `clean`. It only
 * navigates and opens dialogs; it never submits anything.
 */

import type { Router } from 'vue-router'
import { PRIMARY, SETTINGS } from '@/utils/navItems'
import type { useUiStore } from '@/stores/ui'

type Ui = ReturnType<typeof useUiStore>

const SETTLE_MS = 1500

const DIALOGS = ['target', 'scan', 'finding', 'signature', 'tags', 'shortcuts'] as const

export interface SweepLine {
  theme: 'dark' | 'light'
  state: string
  rules: string[]
}

function settle(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, SETTLE_MS))
}

/**
 * Run the sweep; returns the lines and restores the theme.
 */
export async function sweep(router: Router, ui: Ui): Promise<SweepLine[]> {
  const { default: axe } = await import('axe-core')
  const root = document.documentElement
  const theme = root.getAttribute('data-theme')
  const lines: SweepLine[] = []

  async function check(themeName: SweepLine['theme'], state: string): Promise<void> {
    await settle()

    const result = await axe.run(document, { rules: { region: { enabled: false } } })
    const rules = result.violations
      .filter((rule) => !rule.nodes.every((node) => node.target.join(' ').includes('panel-entry')))
      .map((rule) => `${rule.id} (${rule.nodes.length}): ${rule.nodes.slice(0, 3).map((node) => node.target.join(' ')).join(', ')}`)

    lines.push({ theme: themeName, state, rules })
  }

  try {
    for (const themeName of ['dark', 'light'] as const) {
      root.setAttribute('data-theme', themeName)

      for (const item of [...PRIMARY, SETTINGS]) {
        await router.push(item.path)
        await check(themeName, item.path)
      }

      ui.openPalette()
      await check(themeName, 'command palette')
      ui.closePalette()

      for (const dialog of DIALOGS) {
        ui.open(dialog)
        await check(themeName, `dialog ${dialog}`)
        ui.close()
      }
    }
  } finally {
    if (theme) root.setAttribute('data-theme', theme)
  }

  return lines
}
