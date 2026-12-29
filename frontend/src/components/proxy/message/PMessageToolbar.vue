<script setup lang="ts">
/**
 * Toolbar of the message viewer: label, mode tabs, the secrets reveal
 * toggle, find and copy; wrapping, line numbers, folding and download are
 * in its ⋯ menu.
 *
 * With a `lead` (the exchange's own tabs) the modes fold into one menu, so
 * there is a single row of tabs. Mode tabs are only shown when there is more than one mode to choose.
 * `mode`, `reveal`, `wrap` and `numbers` are bound with `v-model`; copy is
 * emitted so the viewer decides what the current mode shows.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import { MODE_LABELS, type MessageMode } from '@/composables/useMessageContent'
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import PMessageMoreMenu from './PMessageMoreMenu.vue'

interface Props {
  label:       string
  facts:       string
  modes:       MessageMode[]
  secrets:     number
  downloadUrl: string | null
  canMaskDownload: boolean
  findable:    boolean
  foldable:    boolean
  numbered:    boolean
}

defineProps<Props>()

const emit = defineEmits<{ copy: []; find: []; foldAll: []; unfoldAll: [] }>()

const mode = defineModel<MessageMode>('mode', { required: true })
const reveal = defineModel<boolean>('reveal', { required: true })
const wrap = defineModel<boolean>('wrap', { required: true })
const numbers = defineModel<boolean>('numbers', { required: true })
</script>

<template>
  <header class="p-message__bar">
    <slot name="lead"><span v-if="label" class="p-message__label">{{ label }}</span></slot>

    <div v-if="modes.length > 1 && !$slots.lead" class="p-message__modes" role="tablist">
      <button
        v-for="item in modes"
        :key="item"
        type="button"
        role="tab"
        class="p-message__mode"
        :class="{ 'is-active': mode === item }"
        :aria-selected="mode === item"
        @click="mode = item"
      >
        {{ MODE_LABELS[item] }}
      </button>
    </div>

    <div class="p-message__tools">
      <DropdownMenu v-if="modes.length > 1 && $slots.lead">
        <DropdownMenuTrigger as-child>
          <button type="button" class="p-message__tool p-message__pick" title="Show as">{{ MODE_LABELS[mode] }}<PIcon name="chevron-down" :size="12" /></button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" :side-offset="6">
          <DropdownMenuRadioGroup :model-value="mode" @update:model-value="(value) => (mode = value as MessageMode)">
            <DropdownMenuRadioItem v-for="item in modes" :key="item" :value="item">{{ MODE_LABELS[item] }}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
        </DropdownMenuContent>
      </DropdownMenu>

      <button
        v-if="secrets"
        type="button"
        class="p-message__tool p-message__secrets"
        :class="{ 'is-revealed': reveal }"
        :aria-pressed="reveal"
        :title="reveal ? 'Hide secrets again, in every message' : 'Show the masked secrets, in every message until you hide them'"
        @click="reveal = !reveal"
      >
        <PIcon name="eye" :size="13" />
        {{ reveal ? 'Shown' : secrets }}
      </button>

      <button v-if="findable" type="button" class="p-message__tool" aria-label="Find in message" title="Find (Ctrl+F)" @click="emit('find')">
        <PIcon name="search" :size="13" />
      </button>

      <button type="button" class="p-message__tool" aria-label="Copy" @click="emit('copy')">
        <PIcon name="copy" :size="13" />
      </button>

      <PMessageMoreMenu
        v-model:wrap="wrap"
        v-model:numbers="numbers"
        :facts="facts"
        :foldable="foldable"
        :numbered="numbered"
        :download-url="downloadUrl"
        :can-mask-download="canMaskDownload"
        @fold-all="emit('foldAll')"
        @unfold-all="emit('unfoldAll')"
      />
    </div>
  </header>
</template>

<style scoped>
.p-message__bar {
  display: flex;
  align-items: center;
  gap: 6px;
  height: 40px;
  flex-shrink: 0;
  padding: 0 8px 0 18px;
}

.p-message__tools {
  display: flex;
  flex-shrink: 0;
  align-items: center;
  gap: 2px;
  margin-left: auto;
}

.p-message__label {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  margin-right: 4px;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-message__modes {
  display: flex;
  gap: 2px;
  min-width: 0;
  overflow: auto hidden;
  scrollbar-width: none;
}

.p-message__mode {
  height: 24px;
  padding: 0 9px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-message__mode:hover {
  color: var(--fg-muted);
}

.p-message__mode.is-active {
  color: var(--fg);
  background: var(--active);
}

:deep(.p-message__tool) {
  flex-shrink: 0;
  white-space: nowrap;
  height: 26px;
  min-width: 26px;
  padding: 0 7px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

:deep(.p-message__tool:hover) {
  color: var(--fg);
  background: var(--hover);
}

:deep(.p-message__tool.is-on) {
  color: var(--fg-muted);
}

.p-message__pick {
  gap: 5px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-message__secrets {
  gap: 5px;
  color: var(--fg-subtle);
}

.p-message__secrets.is-revealed {
  color: var(--warn);
  background: var(--warn-bg);
}

@container message (max-width: 420px) {
  .p-message__mode {
    padding: 0 6px;
  }
}
</style>
