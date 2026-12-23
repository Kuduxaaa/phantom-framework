<script setup lang="ts">
/**
 * Payload library sidebar: search, creating a list in place, and the
 * lists by name with their item counts. Archived collections appear on request.
 * Each row has a right-click menu (`PPayloadNavRow`).
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import PPayloadCreateForm from './PPayloadCreateForm.vue'
import PPayloadNavRow from './PPayloadNavRow.vue'
import type { PayloadCollection } from '@/api/payloadTypes'
import { usePayloadsStore } from '@/stores/payloads'

const CHOICES = [
  { value: 'current', label: 'Lists in use' },
  { value: 'all',     label: 'With archived' },
]

const store = usePayloadsStore()

const search = ref<string>('')
const creating = ref<boolean>(false)

const filter = computed<string>({
  get: () => (store.showArchived ? 'all' : 'current'),
  set: (value) => { store.showArchived = value === 'all' },
})

function matches(collection: PayloadCollection): boolean {
  const query = search.value.trim().toLowerCase()

  if (!query) {
    return true
  }

  return [collection.name, collection.category ?? '', ...collection.tags].some((value) => value.toLowerCase().includes(query))
}

function sorted(list: PayloadCollection[]): PayloadCollection[] {
  return list.filter(matches).sort((a, b) => a.name.localeCompare(b.name))
}

const sections = computed(() => [
  { key: 'own',     label: 'Your lists', items: sorted(store.own) },
  { key: 'global',  label: 'Global',     items: sorted(store.global) },
  { key: 'builtin', label: 'Built-in',   items: sorted(store.builtin) },
].filter((group) => group.items.length > 0))

const anyShown = computed(() => sections.value.some((group) => group.items.length > 0))

function startCreate(): void {
  creating.value = true
}
</script>

<template>
  <PSecondaryNav title="Payloads">
    <template #action>
      <button type="button" class="p-payside__add" aria-label="New collection" title="New collection" @click="startCreate">
        <PIcon name="plus" :size="14" />
      </button>
    </template>

    <div class="p-payside">
      <PListFilter v-model:query="search" v-model:filter="filter" :choices="CHOICES" placeholder="Filter lists" />

      <PPayloadCreateForm v-if="creating" @close="creating = false" />

      <div v-if="!store.loaded && store.loading" class="p-payside__loading" role="status" aria-busy="true" aria-label="Loading">
        <span v-for="index in 4" :key="index" class="phantom-skeleton" aria-hidden="true" />
      </div>

      <p v-else-if="store.error" class="p-payside__error">{{ store.error }}</p>

      <template v-else>
        <section v-for="group in sections" :key="group.key" class="p-payside__group" :aria-label="group.label">
          <h3>{{ group.label }}</h3>
          <PPayloadNavRow v-for="collection in group.items" :key="collection.id" :collection="collection" :active="store.activeId === collection.id" />
        </section>
        <p v-if="!anyShown" class="p-payside__empty">{{ search ? 'Nothing matches' : 'No lists yet' }}</p>
      </template>
    </div>
  </PSecondaryNav>
</template>

<style scoped>
.p-payside {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-bottom: 12px;
}

.p-payside__add {
  width: 24px;
  height: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 6px;
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-payside__add:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-payside__group {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-payside__group + .p-payside__group {
  margin-top: 10px;
}

.p-payside__group h3 {
  margin: 0 0 4px;
  padding: 0 8px;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-payside__empty,
.p-payside__error {
  margin: 0;
  padding: 4px 8px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-payside__error {
  color: var(--err);
}

.p-payside__loading {
  display: grid;
  gap: 6px;
}

.p-payside__loading span {
  height: 30px;
  border-radius: var(--r-2);
}
</style>
