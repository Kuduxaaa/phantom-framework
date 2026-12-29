<script setup lang="ts">
/**
 * Payload library: reusable lists of test values, in a workspace or in the
 * global library shared by every workspace. Collections are filled by hand,
 * by import, or from any text selected in a message viewer, and feed
 * other tools (Intruder, scans) later.
 */

import { onMounted, ref } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PPayloadAddBox from '@/components/payloads/PPayloadAddBox.vue'
import PPayloadDetails from '@/components/payloads/PPayloadDetails.vue'
import PPayloadHeader from '@/components/payloads/PPayloadHeader.vue'
import PPayloadImport from '@/components/payloads/PPayloadImport.vue'
import PPayloadList from '@/components/payloads/PPayloadList.vue'
import PPayloadSidebar from '@/components/payloads/PPayloadSidebar.vue'
import { usePayloadsStore } from '@/stores/payloads'

const store = usePayloadsStore()

const importing = ref<boolean>(false)

onMounted(async () => {
  if (store.activeId !== null) {
    void store.reloadItems()
  }

  await store.load()

  const first = store.collections.find((item) => !item.archived)

  if (store.activeId === null && first) {
    void store.open(first.id)
  }
})
</script>

<template>
  <PPayloadSidebar />

  <PMainPanel>
    <div v-if="store.active" :key="store.active.id" class="p-payloads">
      <div class="p-payloads__top">
        <PPayloadHeader :collection="store.active" @import="importing = true" />
        <PPayloadDetails :collection="store.active" />
        <PPayloadAddBox v-if="!store.active.archived && !store.active.read_only" :collection-id="store.active.id" />

        <input
          v-if="store.active.item_count || store.search"
          v-model.trim="store.search"
          class="p-payloads__search"
          type="search"
          spellcheck="false"
          placeholder="Search values in this list"
          aria-label="Search values in this list"
        />
      </div>

      <div v-if="store.itemsLoading && !store.items.length" class="p-payloads__loading" role="status" aria-busy="true" aria-label="Loading">
        <span v-for="index in 8" :key="index" class="phantom-skeleton" aria-hidden="true" />
      </div>

      <p v-else-if="store.itemsError" class="p-payloads__error">{{ store.itemsError }}</p>

      <div v-else-if="!store.items.length && store.search" class="p-payloads__empty">
        <strong>Nothing matches</strong>
        <span>No value in this list contains “{{ store.search }}”.</span>
      </div>

      <div v-else-if="!store.items.length" class="p-payloads__empty">
        <strong>No payloads yet</strong>
        <span v-if="store.active.read_only">This is a built-in list. Make a copy to add your own values.</span>
        <span v-else>Type or paste them above, import a file, or select text in a request and choose Add to payloads.</span>
      </div>

      <PPayloadList v-else :collection="store.active" />

      <PPayloadImport v-model:open="importing" :collection="store.active" />
    </div>

    <PEmptyTorii as="h1"
      v-else
      title="Payload library"
      hint="Reusable lists of test values for Intruder. Pick a list, or make one with + beside the search."
    />
  </PMainPanel>
</template>

<style scoped>
.p-payloads {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  animation: p-payloads-in var(--dur-slow) var(--ease-out);
}

.p-payloads__top {
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: var(--page-top) var(--page-x) 16px;
}

.p-payloads__search {
  height: 32px;
  padding: 0 12px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-payloads__loading {
  display: grid;
  gap: 6px;
  padding: 12px 40px;
}

.p-payloads__loading span {
  height: 28px;
  border-radius: var(--r-2);
}

.p-payloads__error {
  margin: 0;
  padding: 20px 40px;
  font-size: var(--t-base);
  color: var(--err);
}

.p-payloads__empty {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  padding: 72px 40px;
  text-align: center;
}

.p-payloads__empty strong {
  font-family: var(--font-display);
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-payloads__empty span {
  max-width: 420px;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-faint);
}

@keyframes p-payloads-in {
  from {
    opacity: 0;
    transform: translateY(4px);
  }
}

@media (max-width: 639.98px) {
  .p-payloads__empty {
    padding-left: 14px;
    padding-right: 14px;
  }
}
</style>
