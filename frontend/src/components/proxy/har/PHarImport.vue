<script setup lang="ts">
/**
 * Import a HAR file into the active workspace, in the docked panel.
 *
 * Choosing or dropping a file runs a dry run on the backend (nothing is
 * stored) and shows what would be imported. "Only in-scope requests"
 * narrows it; Import stores the flows in one transaction, and the
 * history reloads on the backend's event. When enabled plugins add
 * importers, a format choice reads other files (a Burp export, for
 * example) through them.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSelect, { type SelectOption } from '@/components/atoms/PSelect.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PHarPreview from './PHarPreview.vue'
import { useHarImport } from '@/composables/useHarImport'
import { usePluginsStore } from '@/stores/plugins'
import { useWorkspaceStore } from '@/stores/workspace'
import { formatBytes } from '@/utils/format'

const open = defineModel<boolean>('open', { required: true })

const workspace = useWorkspaceStore()
const plugins = usePluginsStore()
const state = useHarImport()

const accept = computed<string>(() => {
  const importer = state.importer.value

  return importer ? importer.extensions.map((extension) => `.${extension}`).join(',') : '.har,application/json,.json'
})

const formats = computed<SelectOption[]>(() => [
  { value: '', label: 'HAR' },
  ...plugins.importers.map((item) => ({ value: `${item.plugin}:${item.id}`, label: `${item.label} · ${item.plugin_name}` })),
])

const chosen = computed<string>(() => (state.importer.value ? `${state.importer.value.plugin}:${state.importer.value.id}` : ''))

function pick(key: string): void {
  void state.use(plugins.importers.find((item) => `${item.plugin}:${item.id}` === key) ?? null)
}

const dragging = ref<boolean>(false)
const picker = ref<HTMLInputElement | null>(null)

watch(open, (value) => {
  if (!value) {
    state.reset()
  } else {
    void plugins.ensure()
  }
}, { immediate: true })

function onDrop(event: DragEvent): void {
  dragging.value = false
  void state.choose(event.dataTransfer?.files[0] ?? null)
}

async function submit(): Promise<void> {
  if (await state.run()) {
    open.value = false
  }
}
</script>

<template>
  <PComposer
    v-model:open="open"
    title="Import HAR"
    :description="`Requests from a browser, Burp, Caido or a Phantom export go into the history. Nothing is sent to any host.`"
  >
    <label v-if="plugins.importers.length" class="p-harimp__format">
      <span>Read as</span>
      <PSelect :model-value="chosen" :options="formats" size="sm" @update:model-value="pick" />
    </label>

    <div
      class="p-harimp__drop"
      :class="{ 'is-dragging': dragging, 'has-file': state.file.value }"
      @dragover.prevent="dragging = true"
      @dragleave="dragging = false"
      @drop.prevent="onDrop"
      @click="picker?.click()"
    >
      <PIcon name="upload" :size="18" />
      <template v-if="state.file.value">
        <strong>{{ state.file.value.name }}</strong>
        <span>{{ formatBytes(state.file.value.size) }} · click to choose another</span>
      </template>
      <template v-else>
        <strong>{{ state.importer.value ? `Drop a ${state.importer.value.extensions.map((extension) => `.${extension}`).join(' or ')} file or click to choose` : 'Drop a .har file or click to choose' }}</strong>
        <span>Up to 50 MB and 50,000 requests</span>
      </template>
      <input ref="picker" type="file" :accept="accept" hidden @change="state.choose(($event.target as HTMLInputElement).files?.[0] ?? null)" />
    </div>

    <div v-if="state.checking.value" class="p-harimp__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="state.error.value" class="p-harimp__error" role="alert">{{ state.error.value }}</p>

    <template v-else-if="state.preview.value">
      <PHarPreview :result="state.preview.value" />

      <label v-if="state.preview.value.out_of_scope" class="p-harimp__option">
        <input v-model="state.inScopeOnly.value" type="checkbox" />
        Only in-scope requests
        <span>{{ state.preview.value.out_of_scope.toLocaleString() }} out of scope would be left out</span>
      </label>
    </template>

    <template #footer>
      <PButton variant="ghost" @click="open = false">Cancel</PButton>
      <PButton variant="accent" :disabled="!state.preview.value || !state.count.value || state.importing.value" @click="submit">
        {{ state.importing.value ? 'Importing…' : state.preview.value ? `Import ${state.count.value.toLocaleString()}` : 'Import' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-harimp__format {
  display: flex;
  align-items: center;
  gap: 10px;
  margin-bottom: 10px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-harimp__format :deep(.p-select) {
  flex: 1;
}

.p-harimp__drop {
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
  transition:
    box-shadow var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-harimp__drop:hover {
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-harimp__drop.is-dragging {
  box-shadow: inset 0 0 0 1px var(--accent);
}

.p-harimp__drop strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-harimp__drop span {
  font-size: var(--t-sm);
}

.p-harimp__loading {
  display: grid;
  gap: 8px;
}

.p-harimp__loading span {
  height: 28px;
  border-radius: var(--r-2);
}

.p-harimp__error {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-harimp__option {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-harimp__option span {
  width: 100%;
  padding-left: 22px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
