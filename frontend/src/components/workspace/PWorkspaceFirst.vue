<script setup lang="ts">
/**
 * What to look at first in the workspace: its open findings by
 * severity and their worst weaknesses, and beside them what happened
 * lately: the latest scans and whatever the page adds (`aside`). An empty
 * workspace says how to begin instead.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import PFindingGroups from '@/components/findings/PFindingGroups.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSeverityBar from '@/components/molecules/PSeverityBar.vue'
import PScanLines from '@/components/scans/PScanLines.vue'
import { useFindingsStore } from '@/stores/findings'
import { useProxyStore } from '@/stores/proxy'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import { isOpenFinding } from '@/utils/findingView'

const WEAKNESSES = 10
const SCANS = 5

const router = useRouter()
const findings = useFindingsStore()
const scans = useScansStore()
const proxy = useProxyStore()
const ui = useUiStore()

const open = computed(() => findings.items.filter(isOpenFinding))

function openFinding(id: number): void {
  void router.push({ path: '/targets', query: { finding: String(id) } })
}

function openScan(id: number): void {
  void router.push(`/scans/${id}`)
}
</script>

<template>
  <section v-if="!open.length && !scans.items.length" class="p-block">
    <header class="p-block__head"><h2>Start here</h2></header>
    <ol class="p-lines">
      <li>
        <button type="button" class="p-line" @click="router.push('/agent')"><PIcon name="agent" :size="16" /><span class="p-line__text">Tell the agent what to look into</span></button>
      </li>
      <li>
        <button type="button" class="p-line" @click="ui.open('target')"><PIcon name="target" :size="16" /><span class="p-line__text">Add a target</span></button>
      </li>
      <li>
        <button type="button" class="p-line" @click="ui.open('scan')"><PIcon name="scan" :size="16" /><span class="p-line__text">Scan a site</span></button>
      </li>
      <li v-if="!proxy.status?.running">
        <button type="button" class="p-line" @click="router.push('/proxy')"><PIcon name="proxy" :size="16" /><span class="p-line__text">Capture traffic with the proxy</span></button>
      </li>
    </ol>
  </section>

  <div v-else class="p-first">
    <section class="p-block">
      <header class="p-block__head">
        <h2>Open findings</h2>
        <button v-if="open.length" type="button" @click="router.push('/targets')">By target</button>
      </header>
      <template v-if="open.length">
        <PSeverityBar class="p-first__mix" :findings="open" />
        <PFindingGroups :findings="open" :limit="WEAKNESSES" @open="openFinding" />
      </template>
      <p v-else class="p-block__empty">Nothing is open.</p>
    </section>

    <div class="p-first__aside">
      <section v-if="scans.items.length" class="p-block">
        <header class="p-block__head">
          <h2>Latest scans</h2>
          <button type="button" @click="router.push('/scans')">See all</button>
        </header>
        <PScanLines :scans="scans.items" :limit="SCANS" @open="openScan" />
      </section>
      <slot name="aside" />
    </div>
  </div>
</template>

<style scoped>
.p-first {
  display: grid;
  grid-template-columns: minmax(0, 1fr) minmax(300px, 380px);
  align-items: start;
  gap: 36px 56px;
}

.p-first__aside {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 32px;
  min-width: 0;
}

@container (max-width: 900px) {
  .p-first {
    grid-template-columns: minmax(0, 1fr);
  }
}

.p-first__mix {
  margin: 8px 0 14px;
}
</style>
