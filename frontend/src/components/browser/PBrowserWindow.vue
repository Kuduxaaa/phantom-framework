<script setup lang="ts">
/**
 * The live view of the research browser: its sessions, an address bar
 * and the page of the chosen session. The user drives it after taking
 * over, or watches an agent do it.
 */

import { computed, ref, watch } from 'vue'
import { driveApi } from '@/api/resources'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PBrowserScreen from '@/components/browser/PBrowserScreen.vue'
import PBrowserSessions from '@/components/browser/PBrowserSessions.vue'
import { useBrowserDriveStore } from '@/stores/browserDrive'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const emit = defineEmits<{ shape: [picture: { width: number; height: number }, room: { width: number; height: number }] }>()

const drive = useBrowserDriveStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const field = ref<HTMLInputElement | null>(null)
const address = ref<string>('')
const typing = ref<boolean>(false)
const busy = ref<boolean>(false)

const seat = computed(() => drive.seat)
const mine = computed<boolean>(() => seat.value?.holder === 'user')
const watched = computed<boolean>(() => seat.value?.holder === 'agent')

watch(() => [seat.value?.name, seat.value?.url], () => {
  if (!typing.value) {
    address.value = seat.value?.url && seat.value.url !== 'about:blank' ? seat.value.url : ''
  }
}, { immediate: true })

async function act(action: () => Promise<unknown>): Promise<void> {
  busy.value = true

  try {
    await action()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

/**
 * The first click selects the whole address, as in any browser, so what
 * is typed replaces it; a click in a focused field places the caret.
 */
function press(event: MouseEvent): void {
  if (event.button === 0 && document.activeElement !== field.value) {
    event.preventDefault()
    field.value?.focus()
  }
}

function focused(): void {
  typing.value = true
  field.value?.select()
}

async function go(): Promise<void> {
  const url = address.value.trim()

  if (!url || busy.value) {
    return
  }

  field.value?.blur()
  await act(async () => {
    if (!mine.value) {
      await drive.control('user')
    }

    const step = await drive.open(url)

    if (step?.status === 'failed') {
      ui.notify(step.note ?? 'The page did not open')
    }
  })
}

function move(action: 'back' | 'forward' | 'reload'): void {
  const name = seat.value?.name

  if (name !== undefined && workspace.ready) {
    void act(() => driveApi.act(name, action))
  }
}
</script>

<template>
  <div v-if="seat && workspace.ready" class="p-bwin">
    <PBrowserSessions />
    <form class="p-bwin__bar" @submit.prevent="go">
      <button type="button" aria-label="Back" title="Back" :disabled="!seat.live || watched || busy" @click="move('back')"><PIcon name="chevron-left" :size="16" /></button>
      <button type="button" aria-label="Forward" title="Forward" :disabled="!seat.live || watched || busy" @click="move('forward')"><PIcon name="chevron-right" :size="16" /></button>
      <button type="button" aria-label="Reload" title="Reload" :disabled="!seat.live || watched || busy" @click="move('reload')"><PIcon name="refresh" :size="14" /></button>
      <input ref="field" v-model="address" aria-label="Address" placeholder="Where to?" autocomplete="off" autocapitalize="off" spellcheck="false" :disabled="watched" @mousedown="press" @focus="focused" @blur="typing = false">
      <PButton v-if="mine" :disabled="busy" @click="act(() => drive.control(null))">Give it back</PButton>
      <PButton v-else-if="!watched && seat.live" :disabled="busy" @click="act(() => drive.control('user'))">Take over</PButton>
    </form>
    <PBrowserScreen :key="seat.name" class="p-bwin__screen" :seat="seat" @take="act(() => drive.control('user'))" @shape="(picture, room) => emit('shape', picture, room)" />
  </div>
</template>

<style scoped>
.p-bwin {
  display: flex;
  flex-direction: column;
  min-width: 0;
  height: 100%;
  background: var(--surface);
}

.p-bwin > :deep(.p-seats) {
  flex-shrink: 0;
  padding: 6px 6px 0;
}

.p-bwin__bar {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 6px;
}

.p-bwin__bar > button[aria-label] {
  flex-shrink: 0;
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-subtle);
}

.p-bwin__bar > button[aria-label]:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-bwin__bar > button[aria-label]:disabled {
  opacity: 0.35;
}

.p-bwin__bar input {
  flex: 1;
  min-width: 0;
  height: 34px;
  margin: 0 4px;
  padding: 0 14px;
  border: 0;
  border-radius: var(--r-2);
  background: var(--hover);
  font-size: var(--t-base);
  color: var(--fg);
  outline: none;
}

.p-bwin__bar input:focus {
  box-shadow: 0 0 0 1px var(--line-strong);
}

.p-bwin__screen {
  flex: 1;
  min-height: 0;
}
</style>
