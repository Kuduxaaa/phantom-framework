<script setup lang="ts">
/**
 * The research browser control in the Proxy header: open the active
 * vault's dedicated browser (its own profile, traffic through Phantom's
 * proxy, Phantom's certificates accepted without installing the CA), or
 * close it; the menu also deletes the profile (cookies, history, cache)
 * once the browser is closed. While it is open the menu lists its tabs
 * (`PProxyBrowserTabs`) to open their captured request or keep a
 * screenshot as evidence. Opening needs the proxy to be capturing
 * into this vault, and the button says so instead of failing.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PProxyBrowserTabs from '@/components/proxy/PProxyBrowserTabs.vue'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { browserApi } from '@/api/resources'
import type { BrowserStatus } from '@/api/browserTypes'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

const proxy = useProxyStore()
const vaults = useVaultsStore()
const ui = useUiStore()

const status = ref<BrowserStatus | null>(null)
const busy = ref<boolean>(false)

const open = computed<boolean>(() => Boolean(status.value?.sessions.some((item) => item.vault_id === vaults.activeId)))
const hasProfile = computed<boolean>(() => Boolean(vaults.activeId !== null && status.value?.profiles.includes(vaults.activeId)))
const hint = computed<string>(() => {
  if (!status.value?.executable) return 'No Chrome, Edge, Brave or Vivaldi found; set PHANTOM_BROWSER'
  if (!proxy.capturingHere) return 'Start capturing first to open the browser'

  return open.value ? 'The research browser is open' : 'Open a separate browser that goes through the proxy'
})

async function refresh(): Promise<void> {
  status.value = await browserApi.status().catch(() => null)
}

async function act(action: () => Promise<unknown>, message: string): Promise<void> {
  if (vaults.activeId === null) return

  busy.value = true

  try {
    await action()
    ui.notify(message)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
    await refresh()
  }
}

onMounted(refresh)
</script>

<template>
  <DropdownMenu @update:open="(value: boolean) => value && refresh()">
    <DropdownMenuTrigger as-child>
      <PButton variant="ghost" size="sm" :title="hint" :aria-label="`Research browser: ${hint}`">
        <template #icon><PIcon name="globe" :size="12" /></template>
        Browser<span v-if="open" class="p-browser-btn__dot" aria-hidden="true" />
      </PButton>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" class="w-64">
      <template v-if="open && vaults.activeId !== null">
        <PProxyBrowserTabs :vault-id="vaults.activeId" />
        <DropdownMenuSeparator class="bg-hair" />
      </template>
      <DropdownMenuItem v-if="!open" :disabled="busy || !proxy.capturingHere || !status?.executable" @select="act(() => browserApi.launch(vaults.activeId!), 'Research browser opened')">
        Open research browser
      </DropdownMenuItem>
      <DropdownMenuItem v-else :disabled="busy" @select="act(() => browserApi.stop(vaults.activeId!), 'Research browser closed')">
        Close research browser
      </DropdownMenuItem>
      <DropdownMenuSeparator class="bg-hair" />
      <DropdownMenuItem :disabled="busy || open || !hasProfile" @select="act(() => browserApi.deleteProfile(vaults.activeId!), 'Browser profile deleted')">
        Delete its profile (cookies, history)
      </DropdownMenuItem>
      <p class="p-browser-btn__hint">{{ hint }}</p>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-browser-btn__dot {
  display: inline-block;
  width: 6px;
  height: 6px;
  margin-left: 6px;
  border-radius: 50%;
  background: var(--ok);
}

.p-browser-btn__hint {
  margin: 4px 8px 6px;
  font-size: 11.5px;
  color: var(--fg-faint);
}
</style>
