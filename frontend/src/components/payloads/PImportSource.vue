<script setup lang="ts">
/**
 * Where an import comes from: pasted text, or a file (read as bytes so
 * the backend can detect its encoding). Files can be dropped onto the
 * drop zone.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import type { PayloadImportState } from '@/composables/usePayloadImport'
import { formatSize } from '@/utils/payloads'

interface Props {
  state: PayloadImportState
}

const props = defineProps<Props>()

const dragging = ref<boolean>(false)
const picker = ref<HTMLInputElement | null>(null)

function onDrop(event: DragEvent): void {
  dragging.value = false

  const dropped = event.dataTransfer?.files[0]

  if (dropped) {
    void props.state.choose(dropped)
  }
}
</script>

<template>
  <section class="p-impsrc">
    <div class="p-impsrc__tabs" role="tablist" aria-label="Import source">
      <button
        v-for="tab in (['paste', 'file'] as const)"
        :key="tab"
        type="button"
        role="tab"
        :aria-selected="state.source.value === tab"
        :class="{ 'is-on': state.source.value === tab }"
        @click="state.source.value = tab"
      >
        {{ tab === 'paste' ? 'Paste' : 'File' }}
      </button>
    </div>

    <textarea
      v-if="state.source.value === 'paste'"
      v-model="state.text.value"
      class="p-impsrc__text"
      rows="9"
      spellcheck="false"
      placeholder="Paste a list: one payload per line, or choose a separator below"
      aria-label="Text to import"
    />

    <div
      v-else
      class="p-impsrc__drop"
      :class="{ 'is-dragging': dragging, 'has-file': state.file.value }"
      @dragover.prevent="dragging = true"
      @dragleave="dragging = false"
      @drop.prevent="onDrop"
      @click="picker?.click()"
    >
      <PIcon name="upload" :size="18" />
      <template v-if="state.file.value">
        <strong>{{ state.file.value.name }}</strong>
        <span>{{ formatSize(state.file.value.size) }} · click to choose another</span>
      </template>
      <template v-else>
        <strong>Drop a file or click to choose</strong>
        <span>TXT, CSV or JSON, up to 10 MB</span>
      </template>
      <input
        ref="picker"
        type="file"
        accept=".txt,.lst,.csv,.json,text/plain,text/csv,application/json"
        hidden
        @change="state.choose(($event.target as HTMLInputElement).files?.[0] ?? null)"
      />
    </div>
  </section>
</template>

<style scoped>
.p-impsrc {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-impsrc__tabs {
  display: inline-flex;
  align-self: flex-start;
  gap: 2px;
  padding: 3px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
}

.p-impsrc__tabs button {
  height: 26px;
  padding: 0 14px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-impsrc__tabs button.is-on {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-impsrc__text {
  width: 100%;
  padding: 10px 12px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  resize: vertical;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  line-height: 1.6;
  color: var(--fg);
}

.p-impsrc__text:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-impsrc__drop {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 28px 16px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  color: var(--fg-faint);
  cursor: pointer;
  text-align: center;
  transition: box-shadow var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-impsrc__drop:hover,
.p-impsrc__drop.is-dragging {
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-impsrc__drop.is-dragging {
  box-shadow: inset 0 0 0 1px var(--accent);
}

.p-impsrc__drop strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-impsrc__drop span {
  font-size: var(--t-sm);
}
</style>
