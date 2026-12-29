<script setup lang="ts">
/**
 * Create a collection from a GraphQL introspection result: one
 * request definition per query or mutation root field that has a
 * usable selection, each a raw POST to fill in and send from
 * Repeater. Choosing a file and an endpoint runs a dry run and
 * previews the requests it would make; Import saves them. See
 * `docs/guides/collections.md`, "Import a GraphQL introspection result".
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import type { RequestCollection } from '@/api/collectionTypes'
import { useGraphqlImport } from '@/composables/useGraphqlImport'
import { formatBytes } from '@/utils/format'

const open = defineModel<boolean>('open', { required: true })

const emit = defineEmits<{ imported: [collection: RequestCollection] }>()

const state = useGraphqlImport()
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
    title="Import a GraphQL introspection result"
    description="The response of the standard introspection query, JSON. Every query or mutation root field with a selection this can build becomes a request definition to fill in and send from Repeater; nothing is sent here."
  >
    <div
      class="p-gqimp__drop"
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
        <strong>Drop an introspection result or click to choose</strong>
        <span>schema.json… up to 10 MB</span>
      </template>
      <input ref="picker" type="file" accept=".json,application/json" hidden @change="state.choose(($event.target as HTMLInputElement).files?.[0] ?? null)" />
    </div>

    <div class="p-gqimp__field">
      <label for="p-gqimp-name">Collection name</label>
      <input id="p-gqimp-name" v-model="state.name.value" type="text" maxlength="120" required @blur="state.inspect()" />
    </div>

    <div class="p-gqimp__field">
      <label for="p-gqimp-base">GraphQL endpoint</label>
      <input id="p-gqimp-base" v-model="state.baseUrl.value" type="url" placeholder="https://api.example.com/graphql" required @keyup.enter="state.inspect()" @blur="state.inspect()" />
    </div>

    <div v-if="state.checking.value" class="p-gqimp__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="state.error.value" class="p-gqimp__error" role="alert">{{ state.error.value }}</p>

    <template v-else-if="state.preview.value">
      <p class="p-gqimp__count">{{ state.preview.value.operations.toLocaleString() }} {{ state.preview.value.operations === 1 ? 'operation' : 'operations' }}</p>
      <ul class="p-gqimp__rows">
        <li v-for="(row, index) in state.preview.value.preview" :key="index">{{ row }}</li>
      </ul>
      <p v-if="state.preview.value.operations > state.preview.value.preview.length" class="p-gqimp__more">…and {{ (state.preview.value.operations - state.preview.value.preview.length).toLocaleString() }} more</p>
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
.p-gqimp__drop {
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

.p-gqimp__drop:hover {
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-gqimp__drop.is-dragging {
  box-shadow: inset 0 0 0 1px var(--accent);
}

.p-gqimp__drop strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-gqimp__drop span {
  font-size: var(--t-sm);
}

.p-gqimp__field {
  display: grid;
  gap: 5px;
  margin-top: 10px;
}

.p-gqimp__field label {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-gqimp__field input {
  width: 100%;
  height: 32px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  color: var(--fg);
  font-size: var(--t-base);
}

.p-gqimp__field input:focus {
  outline: none;
  box-shadow: inset 0 0 0 1px var(--focus), 0 0 0 3px var(--fill-2);
}

.p-gqimp__loading {
  display: grid;
  gap: 8px;
  margin-top: 10px;
}

.p-gqimp__loading span {
  height: 28px;
  border-radius: var(--r-2);
}

.p-gqimp__error {
  margin: 10px 0 0;
  padding: 10px 12px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--err);
  background: color-mix(in srgb, var(--err) 9%, transparent);
}

.p-gqimp__count {
  margin: 10px 0 0;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-gqimp__rows {
  display: grid;
  gap: 2px;
  margin: 6px 0 0;
  padding: 0;
  list-style: none;
  max-height: 220px;
  overflow: auto;
}

.p-gqimp__rows li {
  padding: 6px 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-gqimp__rows li:hover {
  background: var(--hover);
}

.p-gqimp__more {
  margin: 4px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
