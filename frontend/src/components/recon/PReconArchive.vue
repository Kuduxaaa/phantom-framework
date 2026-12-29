<script setup lang="ts">
/**
 * Addresses public archives remember: those worth a look first, then
 * those with parameters. Nothing here was requested.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import type { ReconResult } from '@/api/reconTypes'
import { counted } from '@/utils/scanView'

interface Props {
  found: NonNullable<ReconResult['archive']>
}

const props = defineProps<Props>()

const PAGE = 100

const query = ref<string>('')
const shown = ref<string>('all')
const limit = ref<number>(PAGE)

const choices = computed(() => [
  { value: 'all', label: 'All addresses', count: props.found.urls.length },
  { value: 'notable', label: 'Worth a look', count: props.found.urls.filter((item) => item.notable).length },
  { value: 'params', label: 'With parameters', count: props.found.urls.filter((item) => item.params).length },
])

const rows = computed(() => props.found.urls.filter((item) => (shown.value === 'all' || (shown.value === 'notable' ? item.notable : item.params))
  && item.url.toLowerCase().includes(query.value.trim().toLowerCase())))
</script>

<template>
  <div class="p-rarchive">
    <PListFilter v-model:query="query" v-model:filter="shown" class="p-rarchive__filter" :choices="choices" placeholder="Filter addresses…" />
    <p class="p-rarchive__note">Remembered by web.archive.org; they may be gone by now. Pictures, fonts and styles are left out.{{ found.capped ? ' The archive has more than were asked for.' : '' }}</p>

    <ul v-if="rows.length">
      <li v-for="item in rows.slice(0, limit)" :key="item.url"><code>{{ item.url }}</code><span v-if="item.notable">Worth a look</span><time>{{ item.seen }}</time></li>
    </ul>
    <p v-else class="p-block__empty">{{ found.urls.length ? 'No address matches.' : 'The archive never heard of this one.' }}</p>

    <PButton v-if="rows.length > limit" size="sm" @click="limit += PAGE">Show {{ counted(Math.min(PAGE, rows.length - limit), 'more address', 'more addresses') }}</PButton>
  </div>
</template>

<style scoped>
.p-rarchive__filter {
  max-width: 320px;
  margin: 0 0 12px;
  padding: 0;
}

.p-rarchive__note {
  margin: 0 0 12px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rarchive ul {
  margin: 0 0 12px;
  padding: 0;
  list-style: none;
}

.p-rarchive li {
  display: flex;
  align-items: baseline;
  gap: 14px;
  padding: 9px 0;
  border-top: 1px solid var(--line-soft);
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-rarchive code {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
  font-family: var(--font-mono);
  color: var(--fg);
}

.p-rarchive span {
  flex-shrink: 0;
  color: var(--fg-subtle);
}

.p-rarchive time {
  flex-shrink: 0;
}

@container (max-width: 560px) {
  .p-rarchive li {
    flex-wrap: wrap;
    gap: 4px 14px;
  }

  .p-rarchive code {
    flex-basis: 100%;
  }
}
</style>
