<script setup lang="ts">
/**
 * Findings beside the one being read: the list on the left, with room at
 * its foot for what the page has to add (`foot`), the finding on the
 * right. Where there is no room for both, a finding takes the list's
 * place until it is closed. Which one is read is the findings store's
 * inspected finding.
 */

import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useElementSize } from '@vueuse/core'
import PIcon from '@/components/atoms/PIcon.vue'
import PFindingDetail from './PFindingDetail.vue'
import PFindingIndex from './PFindingIndex.vue'
import { useFindingInspector } from '@/composables/useFindingInspector'
import { t } from '@/i18n'
import { useFindingsStore } from '@/stores/findings'
import type { Finding } from '@/types'

interface Props {
  findings: Finding[]
}

const props = defineProps<Props>()

const ROOM = 760

const store = useFindingsStore()
const state = useFindingInspector()

const root = ref<HTMLElement | null>(null)
const { width } = useElementSize(root)

const first = ref<number | null>(null)

const wide = computed<boolean>(() => width.value >= ROOM)
const read = computed<Finding | null>(() => (state.finding.value && props.findings.some((item) => item.id === state.finding.value!.id) ? state.finding.value : null))

/**
 * With room for both, something is always being read.
 */
watch([wide, first, () => read.value?.id], ([roomy, top, open]) => {
  if (roomy && top !== null && open === undefined) {
    store.inspect(top)
  }
}, { immediate: true })

/**
 * Back to the list, on the row the reader came from.
 */
async function back(): Promise<void> {
  const id = read.value?.id

  state.close()
  await nextTick()
  root.value?.querySelector<HTMLElement>(`[data-row="f${id}"]`)?.focus()
}

onBeforeUnmount(() => store.inspect(null))
</script>

<template>
  <div ref="root" class="p-fsplit" :class="{ 'is-wide': wide }">
    <div v-show="wide || !read" class="p-fsplit__list">
      <PFindingIndex :findings="findings" :read="read?.id ?? null" :follow="wide" @open="(id) => store.inspect(id)" @first="(id) => (first = id)" />
      <slot name="foot" />
    </div>

    <div v-if="read" class="p-fsplit__read">
      <button v-if="!wide" type="button" class="p-fsplit__back" @click="back"><PIcon name="chevron-left" :size="13" />{{ t('findings.list.back') }}</button>
      <PFindingDetail :finding="read" :state="state" />
    </div>
  </div>
</template>

<style scoped>
.p-fsplit__list,
.p-fsplit__read {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
}

.p-fsplit.is-wide {
  display: grid;
  grid-template-columns: clamp(312px, 31%, 420px) minmax(0, 1fr);
  grid-template-rows: minmax(0, 1fr);
}

.is-wide .p-fsplit__list {
  border-right: 1px solid var(--line);
}

.is-wide .p-fsplit__list > :deep(.p-findex) {
  flex: 1 1 0;
}

.is-wide .p-fsplit__list > :deep(.p-missed) {
  flex: 0 0 auto;
  max-height: 55%;
}

.p-fsplit:not(.is-wide) :deep(.p-finding-actions) {
  position: sticky;
  bottom: 0;
  z-index: 1;
  background: var(--surface);
}

.p-fsplit:not(.is-wide) :deep(.p-fdetail) {
  background: none;
}

.p-fsplit__back {
  display: inline-flex;
  align-items: center;
  align-self: flex-start;
  gap: 5px;
  height: 32px;
  margin: 10px 0 -8px 22px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-fsplit__back:hover {
  color: var(--fg);
}
</style>
