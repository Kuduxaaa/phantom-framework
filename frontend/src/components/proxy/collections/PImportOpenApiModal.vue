<script setup lang="ts">
/**
 * Create a collection from an OpenAPI or Swagger description: one
 * request definition per operation, each a raw request to fill in and
 * send from Repeater. Choosing a file runs a dry run and previews the
 * requests it would make; Import saves them. See
 * `docs/guides/collections.md`, "Import an OpenAPI or Swagger description".
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import type { RequestCollection } from '@/api/collectionTypes'
import { useOpenApiImport } from '@/composables/useOpenApiImport'
import { formatBytes } from '@/utils/format'

const open = defineModel<boolean>('open', { required: true })

const emit = defineEmits<{ imported: [collection: RequestCollection] }>()

const state = useOpenApiImport()
const dragging = ref<boolean>(false)
const picker = ref<HTMLInputElement | null>(null)

watch(open, (value) => {
  if (!value) {
    state.reset()
  }
})

function onDrop(event: DragEvent): void {
  dragging.value = false
  state.choose(event.dataTransfer?.files[0] ?? null)
}

async function submit(): Promise<void> {
  const collection = await state.run()

  if (collection) {
    open.value = false
    emit('imported', collection)
  }
}
</script>

<template>
  <PComposer
    v-model:open="open"
    title="Import an OpenAPI or Swagger description"
    description="JSON or YAML, 3.x or 2.0. Every operation becomes a request definition to fill in and send from Repeater; nothing is sent here."
  >
    <div
      class="p-oaimp__drop"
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
        <strong>Drop a description or click to choose</strong>
        <span>openapi.json, swagger.yaml… up to 10 MB</span>
      </template>
      <input ref="picker" type="file" accept=".json,.yaml,.yml,application/json,application/yaml" hidden @change="state.choose(($event.target as HTMLInputElement).files?.[0] ?? null)" />
    </div>

    <div class="p-oaimp__field">
      <label for="p-oaimp-name">Collection name</label>
      <input id="p-oaimp-name" v-model="state.name.value" type="text" maxlength="120" required @blur="state.inspect()" />
    </div>

    <div class="p-oaimp__field">
      <label for="p-oaimp-base">Base URL <span>(only if the description has none absolute)</span></label>
      <input id="p-oaimp-base" v-model="state.baseUrl.value" type="url" placeholder="https://api.example.com" @keyup.enter="state.inspect()" @blur="state.inspect()" />
    </div>

    <div v-if="state.checking.value" class="p-oaimp__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="state.error.value" class="p-oaimp__error" role="alert">{{ state.error.value }}</p>

    <template v-else-if="state.preview.value">
      <p class="p-oaimp__count">{{ state.preview.value.operations.toLocaleString() }} {{ state.preview.value.operations === 1 ? 'operation' : 'operations' }}</p>
      <ul class="p-oaimp__rows">
        <li v-for="(row, index) in state.preview.value.preview" :key="index">{{ row }}</li>
      </ul>
      <p v-if="state.preview.value.operations > state.preview.value.preview.length" class="p-oaimp__more">…and {{ (state.preview.value.operations - state.preview.value.preview.length).toLocaleString() }} more</p>
    </template>

    <template #footer>
      <PButton variant="ghost" @click="open = false">Cancel</PButton>
      <PButton variant="accent" :disabled="!state.preview.value || state.importing.value" @click="submit">
        {{ state.importing.value ? 'Importing…' : state.preview.value ? `Import ${state.preview.value.operations.toLocaleString()}` : 'Import' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-oaimp__drop {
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

.p-oaimp__drop:hover {
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-oaimp__drop.is-dragging {
  box-shadow: inset 0 0 0 1px var(--accent);
}

.p-oaimp__drop strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-oaimp__drop span {
  font-size: var(--t-sm);
}

.p-oaimp__field {
  display: grid;
  gap: 5px;
  margin-top: 10px;
}

.p-oaimp__field label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-oaimp__field label span {
  font-weight: 400;
  color: var(--fg-faint);
  opacity: 0.8;
}

.p-oaimp__field input {
  width: 100%;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  color: var(--fg);
  font-size: var(--t-base);
}

.p-oaimp__field input:focus {
  outline: none;
  box-shadow: inset 0 0 0 1px var(--focus), 0 0 0 3px var(--fill-2);
}

.p-oaimp__loading {
  display: grid;
  gap: 8px;
  margin-top: 10px;
}

.p-oaimp__loading span {
  height: 28px;
  border-radius: var(--r-2);
}

.p-oaimp__error {
  margin: 10px 0 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-oaimp__count {
  margin: 10px 0 0;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-oaimp__rows {
  display: grid;
  gap: 2px;
  margin: 6px 0 0;
  padding: 0;
  list-style: none;
  max-height: 220px;
  overflow: auto;
}

.p-oaimp__rows li {
  padding: 6px 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-oaimp__rows li:hover {
  background: var(--hover);
}

.p-oaimp__more {
  margin: 4px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
