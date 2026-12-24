<script setup lang="ts">
/**
 * The hosts this workspace has captured the most traffic from, with their
 * scope state. A host opens the proxy history filtered to it.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import type { HostSummary } from '@/api/types'

interface Props {
  hosts:   HostSummary[]
  loading: boolean
}

const props = defineProps<Props>()

const router = useRouter()

const peak = computed<number>(() => Math.max(1, ...props.hosts.map((host) => host.count)))

function open(host: string): void {
  void router.push({ path: '/proxy', query: { host } })
}
</script>

<template>
  <section class="p-workspace-traffic">
    <header>
      <h2>Captured traffic</h2>
      <button v-if="hosts.length" type="button" @click="router.push('/proxy')">Open history</button>
    </header>

    <div v-if="loading && !hosts.length" class="p-workspace-traffic__loading" role="status" aria-busy="true" aria-label="Loading">
      <span v-for="index in 4" :key="index" class="phantom-skeleton" aria-hidden="true" />
    </div>

    <p v-else-if="!hosts.length" class="p-workspace-traffic__empty">
      Nothing captured yet. Start the proxy in the sidebar and browse the target.
    </p>

    <ol v-else class="p-workspace-traffic__hosts">
      <li v-for="host in hosts" :key="host.host">
        <button type="button" :title="`Open ${host.host} in history`" @click="open(host.host)">
          <span class="p-workspace-traffic__dot" :class="{ 'is-in': host.in_scope }" :title="host.in_scope ? 'In scope' : 'Out of scope'" />
          <span class="p-workspace-traffic__host">{{ host.host }}</span>
          <span class="p-workspace-traffic__bar"><span :style="{ width: `${(host.count / peak) * 100}%` }" /></span>
          <span class="p-workspace-traffic__count">{{ host.count.toLocaleString() }}</span>
        </button>
      </li>
    </ol>
  </section>
</template>

<style scoped>
.p-workspace-traffic header {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  margin-bottom: 12px;
}

.p-workspace-traffic h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-workspace-traffic header button {
  font-size: 12px;
  font-weight: 500;
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease);
}

.p-workspace-traffic header button:hover {
  color: var(--fg);
}

.p-workspace-traffic__empty {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.55;
  color: var(--fg-faint);
}

.p-workspace-traffic__loading {
  display: grid;
  gap: 8px;
}

.p-workspace-traffic__loading span {
  height: 22px;
  border-radius: var(--r-2);
}

.p-workspace-traffic__hosts {
  margin: 0 -8px;
  padding: 0;
  list-style: none;
}

.p-workspace-traffic__hosts button {
  display: grid;
  grid-template-columns: 8px minmax(0, 1fr) 72px 48px;
  align-items: center;
  gap: 10px;
  width: 100%;
  height: 32px;
  padding: 0 8px;
  border-radius: var(--r-2);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-workspace-traffic__hosts button:hover {
  background: var(--hover);
}

.p-workspace-traffic__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--fg-faint);
  opacity: 0.6;
}

.p-workspace-traffic__dot.is-in {
  background: var(--ok);
  opacity: 1;
}

.p-workspace-traffic__host {
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-workspace-traffic__bar {
  height: 4px;
  border-radius: 999px;
  background: var(--surface-3);
  overflow: hidden;
}

.p-workspace-traffic__bar span {
  display: block;
  height: 100%;
  border-radius: inherit;
  background: color-mix(in srgb, var(--fg) 45%, transparent);
  transition: width var(--dur-slow) var(--ease-out);
}

.p-workspace-traffic__count {
  font-family: var(--font-mono);
  font-size: 12px;
  text-align: right;
  font-variant-numeric: tabular-nums;
  color: var(--fg-subtle);
}
</style>
