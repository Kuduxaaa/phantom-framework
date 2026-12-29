<script setup lang="ts">
/**
 * Sidebar of the proxy page.
 *
 * Switches between the proxy tools and lists what belongs to the open one:
 * for History the scope view (all traffic, only in-scope hosts, bookmarked
 * requests or a saved view, pinned views first) and the hosts seen, busiest
 * first; for Intruder the workspace's attacks; for Comparer its comparisons.
 * Picking the selected host again clears the host filter. `tool`, `scope` and `host` are bound with `v-model`.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import PProxyHostList from './PProxyHostList.vue'
import PProxyViewList from './PProxyViewList.vue'
import PIntruderList from './intruder/PIntruderList.vue'
import PAccessList from './access/PAccessList.vue'
import PComparisonList from './comparer/PComparisonList.vue'
import type { HostSummary } from '@/api/types'
import type { ProxyScope, ProxyTool, ToolItem } from '@/composables/useProxyTools'
import { useAnnotationsStore } from '@/stores/annotations'
import { useComparisonsStore } from '@/stores/comparisons'
import { useIntruderStore } from '@/stores/intruder'
import { useAccessStore } from '@/stores/access'
import { useProxyStore } from '@/stores/proxy'
import { viewIdOf } from '@/utils/historyQuery'

interface Props {
  tools: ToolItem[]
}

defineProps<Props>()

const tool = defineModel<ProxyTool>('tool', { required: true })
const scope = defineModel<ProxyScope>('scope', { required: true })
const host = defineModel<string | null>('host', { required: true })

const proxy = useProxyStore()
const annotations = useAnnotationsStore()
const intruder = useIntruderStore()
const access = useAccessStore()
const comparisons = useComparisonsStore()

const activeView = computed<number | null>(() => viewIdOf(scope.value))

/**
 * One row per host, also when only some of its paths are in scope.
 */
const sortedHosts = computed<HostSummary[]>(() => {
  const merged = new Map<string, HostSummary>()

  for (const item of proxy.hosts) {
    const seen = merged.get(item.host)

    merged.set(item.host, seen ? { ...seen, count: seen.count + item.count, in_scope_count: seen.in_scope_count + item.in_scope_count, in_scope: seen.in_scope || item.in_scope } : item)
  }

  return [...merged.values()].sort((a, b) => b.count - a.count)
})

const totalCount = computed<number>(() => proxy.hosts.reduce((sum, item) => sum + item.count, 0))

const inScopeCount = computed<number>(() =>
  proxy.hosts.reduce((sum, item) => sum + item.in_scope_count, 0),
)

function pickHost(value: string | null): void {
  host.value = host.value === value ? null : value
  tool.value = 'history'
}

function pickScope(value: ProxyScope): void {
  scope.value = value
  host.value = null
  tool.value = 'history'
}

function pickAttack(id: number): void {
  intruder.activeId = id
  tool.value = 'intruder'
}

function pickCheck(id: number): void {
  access.activeId = id
  tool.value = 'access'
}

function removed(id: number): void {
  if (activeView.value === id) {
    scope.value = 'all'
  }
}
</script>

<template>
  <PSecondaryNav title="Proxy">
    <template #rail>
      <button
        v-for="item in tools"
        :key="item.id"
        type="button"
        class="p-proxy-rail"
        :class="{ 'is-active': tool === item.id }"
        :aria-label="item.label"
        :title="item.label"
        :aria-current="tool === item.id ? 'page' : undefined"
        @click="tool = item.id"
      >
        <PIcon :name="item.icon" :size="15" />
        <span v-if="item.urgent" class="p-proxy-rail__dot" />
      </button>
    </template>

    <nav class="p-proxy-nav" aria-label="Proxy tools">
      <button
        v-for="item in tools"
        :key="item.id"
        type="button"
        class="p-proxy-nav__item"
        :class="{ 'is-active': tool === item.id }"
        :aria-current="tool === item.id ? 'page' : undefined"
        @click="tool = item.id"
      >
        <PIcon :name="item.icon" :size="15" />
        <span>{{ item.label }}</span>
        <span v-if="item.urgent" class="p-proxy-nav__badge">{{ item.count }}</span>
        <span v-else-if="item.count" class="p-proxy-nav__count">{{ item.count.toLocaleString() }}</span>
      </button>
    </nav>

    <div v-if="tool === 'history'" class="p-proxy-group">
      <div class="p-proxy-group__label">Traffic</div>

      <button type="button" class="p-proxy-nav__item" :class="{ 'is-active': scope === 'all' && !host }" @click="pickScope('all')">
        <span>All traffic</span>
        <span class="p-proxy-nav__count">{{ totalCount.toLocaleString() }}</span>
      </button>

      <button type="button" class="p-proxy-nav__item" :class="{ 'is-active': scope === 'in-scope' && !host }" @click="pickScope('in-scope')">
        <span>In scope</span>
        <span class="p-proxy-nav__count">{{ inScopeCount.toLocaleString() }}</span>
      </button>

      <button type="button" class="p-proxy-nav__item" :class="{ 'is-active': scope === 'bookmarked' && !host }" @click="pickScope('bookmarked')">
        <span>Bookmarked</span>
      </button>

      <PProxyViewList :views="annotations.pinnedViews" :active="activeView" @pick="(id: number) => pickScope(`view:${id}`)" @removed="removed" />
    </div>

    <div v-if="tool === 'history' && annotations.otherViews.length" class="p-proxy-group">
      <div class="p-proxy-group__label">Saved views <span>{{ annotations.otherViews.length }}</span></div>

      <PProxyViewList :views="annotations.otherViews" :active="activeView" @pick="(id: number) => pickScope(`view:${id}`)" @removed="removed" />
    </div>

    <div v-if="tool === 'intruder' && intruder.attacks.length" class="p-proxy-group">
      <div class="p-proxy-group__label">Attacks <span>{{ intruder.attacks.length }}</span></div>

      <PIntruderList @pick="pickAttack" />
    </div>

    <div v-if="tool === 'access' && access.checks.length" class="p-proxy-group">
      <div class="p-proxy-group__label">Checks <span>{{ access.checks.length }}</span></div>

      <PAccessList @pick="pickCheck" />
    </div>

    <div v-if="tool === 'comparer'" class="p-proxy-group">
      <div class="p-proxy-group__label">Comparisons <span v-if="comparisons.items.length">{{ comparisons.items.length }}</span></div>

      <PComparisonList @pick="tool = 'comparer'" />
    </div>

    <PProxyHostList v-if="tool === 'history' && sortedHosts.length" :hosts="sortedHosts" :active="host" @pick="pickHost" />
  </PSecondaryNav>
</template>

<style scoped>
.p-proxy-rail {
  position: relative;
  width: 32px;
  height: 32px;
  display: grid;
  place-items: center;
  border-radius: var(--r-2);
  color: var(--fg-subtle);
}

.p-proxy-rail:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-proxy-rail.is-active {
  color: var(--fg);
  background: var(--active);
}

.p-proxy-rail__dot {
  position: absolute;
  top: 5px;
  right: 5px;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent);
}

.p-proxy-nav {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-proxy-nav__item {
  display: flex;
  align-items: center;
  gap: 10px;
  height: 32px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-muted);
  text-align: left;
  transition:
    background-color var(--dur-fast) var(--ease),
    color var(--dur-fast) var(--ease);
}

.p-proxy-nav__item svg {
  color: var(--fg-faint);
}

.p-proxy-nav__item:hover:not(.is-planned) {
  background: var(--hover);
  color: var(--fg);
}

.p-proxy-nav__item.is-active {
  background: var(--active);
  color: var(--fg);
}

.p-proxy-nav__item.is-active svg {
  color: var(--fg-muted);
}

.p-proxy-nav__item.is-planned {
  color: var(--fg-faint);
  cursor: default;
}

.p-proxy-nav__count {
  margin-left: auto;
  font-size: var(--t-sm);
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}

.p-proxy-nav__badge {
  margin-left: auto;
  min-width: 20px;
  height: 18px;
  padding: 0 6px;
  border-radius: var(--r-3);
  background: var(--accent-solid);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--on-solid);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  animation: p-proxy-badge 1.8s var(--ease-in-out) infinite;
}

@keyframes p-proxy-badge {
  50% {
    box-shadow: 0 0 0 4px var(--accent-soft);
  }
}

.p-proxy-group {
  display: flex;
  flex-direction: column;
  gap: 1px;
  margin-top: 18px;
}

.p-proxy-group__label {
  display: flex;
  justify-content: space-between;
  padding: 0 8px 6px;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}
</style>
