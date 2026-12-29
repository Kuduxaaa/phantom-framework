<script setup lang="ts">
/**
 * Top bar of the Repeater: the tab strip, new tab, recently closed tabs,
 * then for the active tab its send history, settings and note, Send (or
 * Cancel while a send is in flight), and in ⋯ what to do with the request
 * next: a finding from the last send, or Intruder.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { useAccessStore } from '@/stores/access'
import PRepeaterClosedMenu from './PRepeaterClosedMenu.vue'
import PRepeaterHistory from './PRepeaterHistory.vue'
import PRepeaterSettings from './PRepeaterSettings.vue'
import PRepeaterTabs from './PRepeaterTabs.vue'
import { useFindingFromFlow } from '@/composables/useFindingFromFlow'
import { useRepeaterSend } from '@/composables/useRepeaterSend'
import { useRepeaterTabs } from '@/composables/useRepeaterTabs'
import { useRepeaterStore } from '@/stores/repeater'
import { requestTarget } from '@/utils/repeaterTarget'

interface Props {
  canSend: boolean
}

defineProps<Props>()

const emit = defineEmits<{ intruder: [] }>()

const store = useRepeaterStore()
const access = useAccessStore()
const tabs = useRepeaterTabs()
const sender = useRepeaterSend()
const createFinding = useFindingFromFlow()

const sent = computed(() => (store.activeId === null ? null : store.results[store.activeId]?.flow ?? null))

function errorOf(id: number): string | null {
  return store.results[id]?.error ?? null
}
</script>

<template>
  <div class="p-repeater__bar">
    <PRepeaterTabs
      :tabs="store.tabs"
      :active-id="store.activeId"
      :renaming-id="tabs.renamingId.value"
      :sending="sender.isSending"
      :error="errorOf"
      @select="store.select($event)"
      @rename="tabs.startRename"
      @finish-rename="tabs.finishRename"
      @cancel-rename="tabs.renamingId.value = null"
      @duplicate="tabs.duplicate"
      @close="tabs.close"
      @reopen="tabs.reopen()"
      @move="tabs.move"
    />

    <button type="button" class="p-repeater__icon" aria-label="New request" title="New request (Alt T)" @click="tabs.newTab()">
      <PIcon name="plus" :size="14" />
    </button>

    <PRepeaterClosedMenu @reopen="tabs.reopen" />

    <span class="p-repeater__spacer" />

    <template v-if="store.active && store.activeDetail">
      <PRepeaterHistory :count="store.active.send_count" :target="requestTarget(store.activeDetail).text" />

      <PRepeaterSettings
        :tab="store.activeDetail"
        @settings="tabs.patch(store.activeDetail.id, { settings: $event })"
        @note="tabs.patch(store.activeDetail.id, { note: $event })"
        @profile="tabs.patch(store.activeDetail.id, { session_profile_id: $event })"
      />

      <PMoreMenu label="More for this request">
        <DropdownMenuItem :disabled="!sent" @select="sent && createFinding(sent)">Create finding from the last send…</DropdownMenuItem>
        <DropdownMenuItem :disabled="!canSend" @select="emit('intruder')">Send to Intruder</DropdownMenuItem>
        <DropdownMenuItem :disabled="!sent" @select="sent && access.fromSelection([sent.id])">Access check this request</DropdownMenuItem>
      </PMoreMenu>

      <PButton v-if="sender.activeSending.value" variant="secondary" @click="sender.cancel()">
        <template #icon><PIcon name="stop" :size="12" /></template>
        Cancel
        <kbd class="p-repeater__kbd">Esc</kbd>
      </PButton>

      <PButton v-else variant="accent" @click="sender.send()">
        <template #icon><PIcon name="play" :size="12" /></template>
        Send
        <kbd class="p-repeater__kbd">Ctrl ↵</kbd>
      </PButton>
    </template>
  </div>
</template>

<style scoped>
.p-repeater__bar {
  display: flex;
  align-items: center;
  gap: 6px;
  height: 56px;
  flex-shrink: 0;
  padding: 0 12px;
}

.p-repeater__spacer {
  flex: 1;
}

@container repeater (width < 720px) {
  .p-repeater__bar {
    flex-wrap: wrap;
    height: auto;
    padding-block: 8px;
  }

  .p-repeater__bar > :deep(.p-repeater__tabs) {
    flex-basis: 100%;
  }

  .p-repeater__kbd {
    display: none;
  }
}

.p-repeater__kbd {
  margin-left: 4px;
  padding: 1px 5px;
  border-radius: var(--r-1);
  background: var(--shade-1);
  font-family: var(--font-sans);
  font-size: var(--t-xs);
  font-weight: 500;
}
</style>

<style scoped src="./repeater-icon.css"></style>
