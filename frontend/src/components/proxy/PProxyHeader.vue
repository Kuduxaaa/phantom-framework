<script setup lang="ts">
/**
 * Header of the proxy sheet.
 *
 * Shows the active tool's title and two independent switches: capture
 * (into this vault, or taking over from another vault) and intercept,
 * the research browser, and the session label stored on captured
 * traffic once there is one (set from the ⋯ menu). On
 * History it also offers clearing the history, which asks for a second
 * click that disarms itself after a few seconds. `cleared` is emitted
 * after the history was deleted.
 */

import { computed, onBeforeUnmount, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import PProxyBrowserButton from './PProxyBrowserButton.vue'
import PProxySessionLabel from './PProxySessionLabel.vue'
import PProxySwitch from './PProxySwitch.vue'
import type { ProxyTool } from '@/composables/useProxyTools'
import { useInterceptStore } from '@/stores/intercept'
import { useProxyStore } from '@/stores/proxy'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { requestCount, withKept } from '@/utils/flowDelete'

interface Props {
  title: string
  tool:  ProxyTool
}

defineProps<Props>()

const emit = defineEmits<{ cleared: [] }>()

const CONFIRM_MS = 4000

const proxy = useProxyStore()
const intercept = useInterceptStore()
const ui = useUiStore()
const vaults = useVaultsStore()

const toggling = ref<boolean>(false)
const confirmingClear = ref<boolean>(false)
const clearing = ref<boolean>(false)

const labelling = ref<boolean>(false)
const label = ref<InstanceType<typeof PProxySessionLabel> | null>(null)

/**
 * Show the session label field and write in it, once the menu has closed.
 */
function startLabel(): void {
  labelling.value = true
  window.setTimeout(() => label.value?.focus(), 60)
}

let confirmTimer: number | undefined

const address = computed<string>(() => (proxy.status ? `${proxy.status.host}:${proxy.status.port}` : ''))

const runningElsewhere = computed<boolean>(() => Boolean(proxy.status?.running && !proxy.capturingHere))

const captureLabel = computed<string>(() => {
  if (!proxy.status) return 'Checking proxy'
  if (proxy.capturingHere) return 'Capturing'
  if (runningElsewhere.value) return 'Capturing into another workspace'

  return 'Stopped'
})

const captureAction = computed<string>(() => {
  if (proxy.capturingHere) return 'Stop'

  return runningElsewhere.value ? 'Capture here' : 'Start'
})

onBeforeUnmount(() => window.clearTimeout(confirmTimer))

async function toggleIntercept(): Promise<void> {
  try {
    await intercept.setOptions({ enabled: !intercept.enabled })
  } catch (error) {
    ui.fail(error)
  }
}

async function toggleCapture(): Promise<void> {
  toggling.value = true

  try {
    await proxy.togglePause()
  } catch (error) {
    ui.fail(error)
  } finally {
    toggling.value = false
  }
}

/**
 * First click arms the confirmation; it disarms itself after a few seconds.
 */
function armClear(): void {
  confirmingClear.value = true
  window.clearTimeout(confirmTimer)
  confirmTimer = window.setTimeout(() => (confirmingClear.value = false), CONFIRM_MS)
}

async function clearHistory(): Promise<void> {
  clearing.value = true

  try {
    const { deleted, kept } = await proxy.clear()

    emit('cleared')
    ui.notify(withKept(`Cleared ${requestCount(deleted)}`, kept))
  } catch (error) {
    ui.fail(error)
  } finally {
    clearing.value = false
    confirmingClear.value = false
    window.clearTimeout(confirmTimer)
  }
}
</script>

<template>
  <header class="p-proxy-head">
    <h1 class="p-proxy-head__title">{{ title }}</h1>

    <PProxySwitch
      :on="proxy.capturingHere"
      :other="runningElsewhere"
      :disabled="toggling || !vaults.active"
      :title="address ? `${captureAction} capture · ${address}` : `${captureAction} capture`"
      :action="captureAction"
      @toggle="toggleCapture"
    >
      <span>{{ captureLabel }}</span>
    </PProxySwitch>

    <PProxySwitch
      :on="intercept.enabled"
      :disabled="!intercept.options"
      :title="intercept.enabled ? 'Stop holding traffic' : 'Hold traffic for editing'"
      :action="intercept.enabled ? 'Turn off' : 'Turn on'"
      @toggle="toggleIntercept"
    >
      <span>Intercept {{ intercept.enabled ? 'on' : 'off' }}</span>
      <span v-if="intercept.held.length" class="p-proxy-head__held">{{ intercept.held.length }} held</span>
    </PProxySwitch>

    <span v-if="proxy.status?.error" class="p-proxy-head__error" :title="proxy.status.error">
      {{ proxy.status.error }}
    </span>

    <span class="p-proxy-head__spacer" />

    <PProxySessionLabel v-if="labelling || proxy.status?.session_label" ref="label" @done="labelling = false" />

    <PProxyBrowserButton />

    <template v-if="confirmingClear">
      <PButton variant="ghost" :disabled="clearing" @click="confirmingClear = false">Cancel</PButton>
      <PButton variant="accent" :disabled="clearing" @click="clearHistory">Delete all history</PButton>
    </template>

    <PMoreMenu v-else>
      <DropdownMenuItem :disabled="!proxy.status" @select="startLabel">Label this session…</DropdownMenuItem>
      <DropdownMenuItem v-if="tool === 'history'" :disabled="!proxy.items.length" @select="armClear">Clear history…</DropdownMenuItem>
    </PMoreMenu>
  </header>
</template>

<style scoped>
.p-proxy-head {
  display: flex;
  align-items: center;
  gap: 4px;
  height: 56px;
  flex-shrink: 0;
  padding: 0 14px 0 20px;
}

.p-proxy-head__title {
  margin: 0 12px 0 0;
  font-family: var(--font-display);
  font-size: 17px;
  font-weight: 500;
  letter-spacing: -0.01em;
}

.p-proxy-head__held {
  font-size: 11.5px;
  color: var(--accent);
  font-weight: 500;
}

.p-proxy-head__error {
  max-width: 320px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 12px;
  color: var(--err);
}

.p-proxy-head__spacer {
  flex: 1;
}

@media (max-width: 1366px) {
  .p-proxy-head {
    height: 50px;
    padding: 0 12px 0 16px;
  }
}

@media (max-width: 1099.98px) {
  .p-proxy-head {
    flex-wrap: wrap;
    height: auto;
    min-height: 50px;
    gap: 8px 10px;
    padding: 8px 12px;
  }

  .p-proxy-head > * {
    flex-shrink: 0;
    white-space: nowrap;
  }

  .p-proxy-head__spacer {
    display: none;
  }
}

@media (max-width: 639.98px) {
  .p-proxy-head {
    flex-wrap: nowrap;
    overflow-x: auto;
    scrollbar-width: none;
    min-height: 48px;
  }

  .p-proxy-head::-webkit-scrollbar {
    display: none;
  }

  .p-proxy-head__title {
    font-size: 17px;
  }
}
</style>
