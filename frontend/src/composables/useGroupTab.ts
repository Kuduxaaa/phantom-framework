/**
 * The tab each group of modules was last left on, remembered on this
 * machine, so its entry behind "More" opens where the user was.
 */

import { useLocalStorage } from '@vueuse/core'
import type { NavGroup, NavItem } from '@/utils/navItems'

const last = useLocalStorage<Record<string, string>>('phantom.groups.tab', {})

export function useGroupTab() {
  return {
    remember: (group: NavGroup, view: string): void => {
      last.value = { ...last.value, [group.id]: view }
    },

    /**
     * Where an entry leads: a module's own page, or a group's last tab.
     */
    pathOf: (entry: NavItem | NavGroup): string => {
      if (!('tabs' in entry)) {
        return entry.path
      }

      return (entry.tabs.find((item) => item.id === last.value[entry.id]) ?? entry.tabs[0]).path
    },
  }
}
