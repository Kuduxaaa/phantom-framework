<script setup lang="ts">
/**
 * What of a target can be tested: its endpoints by origin, each with its
 * method, path, parameters, how often it was seen and its findings. An
 * endpoint opens its requests in the proxy history.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import PMethodChip from '@/components/molecules/PMethodChip.vue'
import type { SurfaceEndpoint, SurfaceOrigin } from '@/utils/targetSurface'

interface Props {
  origins: SurfaceOrigin[]
  total:   number
  state:   'loading' | 'ready' | 'failed'
  cut:     boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ retry: [] }>()

const router = useRouter()

const SHOWN = 12

const query = ref<string>('')
const whole = ref<Set<string>>(new Set())
const folded = ref<Set<string>>(new Set())

const shown = computed(() => {
  const words = query.value.trim().toLowerCase()

  return props.origins
    .map((entry) => ({ ...entry, endpoints: words ? entry.endpoints.filter((item) => `${item.method} ${item.path} ${item.parameters.join(' ')}`.toLowerCase().includes(words)) : entry.endpoints }))
    .filter((entry) => entry.endpoints.length)
})

function rows(entry: SurfaceOrigin): SurfaceEndpoint[] {
  return whole.value.has(entry.origin) || query.value ? entry.endpoints : entry.endpoints.slice(0, SHOWN)
}

function fold(origin: string): void {
  const next = new Set(folded.value)

  if (!next.delete(origin)) {
    next.add(origin)
  }

  folded.value = next
}

/**
 * A path such as `/orders/{id}` is searched up to its first variable part.
 */
function requests(entry: SurfaceOrigin, item: SurfaceEndpoint): void {
  void router.push({ path: '/proxy', query: { tool: 'history', host: entry.host, search: item.path.split('{')[0] } })
}
</script>

<template>
  <section class="p-block p-surface">
    <header class="p-block__head">
      <h2>Attack surface <span v-if="total">{{ total }}{{ cut ? '+' : '' }} {{ total === 1 ? 'endpoint' : 'endpoints' }}</span></h2>
      <PSearchInput v-if="total > SHOWN" v-model="query" class="p-surface__search" placeholder="Path, method, parameter" />
    </header>

    <p v-if="state === 'failed'" class="p-block__empty">Could not read the endpoints. <button type="button" class="p-surface__retry" @click="emit('retry')">Try again</button></p>
    <p v-else-if="state === 'ready' && !total" class="p-block__empty">No endpoint is known yet. A scan with crawling, or browsing it through the proxy, fills this.</p>
    <p v-else-if="total && !shown.length" class="p-block__empty">No endpoint matches.</p>

    <div v-for="entry in shown" :key="entry.origin" class="p-surface__origin">
      <button type="button" class="p-surface__head" :aria-expanded="!folded.has(entry.origin)" @click="fold(entry.origin)">
        <PIcon name="chevron-right" :size="12" />
        <strong>{{ entry.origin }}</strong>
        <span>{{ entry.endpoints.length }}</span>
      </button>

      <template v-if="!folded.has(entry.origin)">
        <button v-for="item in rows(entry)" :key="item.id" type="button" class="p-surface__row" title="Show its requests" @click="requests(entry, item)">
          <PMethodChip :method="item.method" />
          <span class="p-surface__path">{{ item.path }}<small v-if="item.parameters.length">?{{ item.parameters.join('&') }}</small></span>
          <span v-if="item.findings" class="p-surface__found">{{ item.findings }} {{ item.findings === 1 ? 'finding' : 'findings' }}</span>
          <span class="p-surface__seen" :title="`Seen ${item.seen} times`">{{ item.seen }}×</span>
        </button>
        <button v-if="rows(entry).length < entry.endpoints.length" type="button" class="p-block__more p-surface__more" @click="whole = new Set([...whole, entry.origin])">Show all {{ entry.endpoints.length }}</button>
      </template>
    </div>
  </section>
</template>

<style scoped>
.p-surface__search {
  width: 220px;
}

.p-surface__retry {
  text-decoration: underline;
}

.p-surface__origin {
  margin-top: 10px;
  overflow: hidden;
  border: 1px solid var(--line-soft);
  border-radius: var(--r-3);
}

.p-surface__head,
.p-surface__row {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  padding: 0 14px;
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-surface__head {
  min-height: 42px;
  gap: 8px;
  background: color-mix(in srgb, var(--fg) 2.5%, transparent);
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-surface__head strong {
  min-width: 0;
  overflow: hidden;
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-surface__head svg {
  flex-shrink: 0;
  transition: transform var(--dur-fast) var(--ease);
}

.p-surface__head[aria-expanded='true'] svg {
  transform: rotate(90deg);
}

.p-surface__row {
  min-height: 36px;
  border-top: 1px solid var(--line-soft);
  font-size: var(--t-base);
}

.p-surface__row > :first-child {
  width: 52px;
  flex-shrink: 0;
}

.p-surface__head:hover,
.p-surface__row:hover {
  background: var(--hover);
}

.p-surface__path {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  font-family: var(--font-mono);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-surface__path small {
  font-size: inherit;
  color: var(--fg-faint);
}

.p-surface__found {
  flex-shrink: 0;
  color: var(--sev-high);
}

.p-surface__seen {
  min-width: 36px;
  flex-shrink: 0;
  text-align: right;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-surface__more {
  display: block;
  width: 100%;
  margin: 0;
  padding: 10px 14px;
  border-top: 1px solid var(--line-soft);
  text-align: left;
}
</style>
