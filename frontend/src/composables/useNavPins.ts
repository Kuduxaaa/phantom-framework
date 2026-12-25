/**
 * The entries of "More" the user keeps in the sidebar itself, in the
 * order they were pinned; scans, the browser and reports until they choose. Remembered on this machine.
 */

import { useLocalStorage } from '@vueuse/core'
import { computed, type ComputedRef } from 'vue'
import { isSetUp } from '@/composables/useModules'
import { MORE, type NavGroup, type NavItem } from '@/utils/navItems'

const ids = useLocalStorage<string[]>('phantom.nav.pinned', ['scans', 'browser', 'reports'])

export interface NavPins {
  pinned:   ComputedRef<(NavItem | NavGroup)[]>
  isPinned: (id: string) => boolean
  toggle:   (id: string) => void
}

const pinned = computed(() => ids.value.map((id) => MORE.find((entry) => entry.id === id)).filter((entry) => entry !== undefined).filter((entry) => isSetUp(entry.id)))

export function useNavPins(): NavPins {
  return {
    pinned,
    isPinned: (id: string): boolean => ids.value.includes(id),
    toggle:   (id: string): void => {
      ids.value = ids.value.includes(id) ? ids.value.filter((item) => item !== id) : [...ids.value, id]
    },
  }
}
