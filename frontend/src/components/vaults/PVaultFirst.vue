<script setup lang="ts">
/**
 * What to look at first in the vault: its open findings, most severe
 * first, then the latest scans. An empty vault says how to begin
 * instead.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import PFindingLines from '@/components/findings/PFindingLines.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PScanLines from '@/components/scans/PScanLines.vue'
import { useFindingsStore } from '@/stores/findings'
import { useProxyStore } from '@/stores/proxy'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { FindingStatus, Severity } from '@/types'

const ORDER: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const DONE: FindingStatus[] = ['RESOLVED', 'DUPLICATE', 'FALSE_POSITIVE', 'WONT_FIX']
const LIMIT = 6

const router = useRouter()
const findings = useFindingsStore()
const scans = useScansStore()
const targets = useTargetsStore()
const proxy = useProxyStore()
const ui = useUiStore()

const open = computed(() => findings.items
  .filter((item) => !DONE.includes(item.status))
  .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.created_at.getTime() - a.created_at.getTime()))

const latest = computed(() => scans.items.slice(0, 4))

function openFinding(id: number): void {
  findings.inspect(id)
  void router.push('/findings')
}

function openScan(id: number): void {
  scans.open(id).catch(ui.fail)
  void router.push('/scans')
}
</script>

<template>
  <section v-if="!open.length && !latest.length" class="p-block">
    <header class="p-block__head"><h2>Start here</h2></header>
    <ol class="p-lines">
      <li>
        <button type="button" class="p-line" @click="router.push('/agent')"><PIcon name="agent" :size="16" /><span class="p-line__text">Tell the agent what to look into</span></button>
      </li>
      <li>
        <button type="button" class="p-line" @click="ui.open('target')"><PIcon name="target" :size="16" /><span class="p-line__text">Add a target</span></button>
      </li>
      <li v-if="targets.items.length">
        <button type="button" class="p-line" @click="ui.open('scan')"><PIcon name="scan" :size="16" /><span class="p-line__text">Run a scan</span></button>
      </li>
      <li v-if="!proxy.status?.running">
        <button type="button" class="p-line" @click="router.push('/proxy')"><PIcon name="proxy" :size="16" /><span class="p-line__text">Capture traffic with the proxy</span></button>
      </li>
    </ol>
  </section>

  <template v-else>
    <section v-if="open.length" class="p-block">
      <header class="p-block__head">
        <h2>Open findings</h2>
        <button type="button" @click="router.push('/findings')">{{ open.length > LIMIT ? `See all ${open.length}` : 'See all' }}</button>
      </header>
      <PFindingLines :findings="open.slice(0, LIMIT)" place @open="openFinding" />
    </section>

    <section v-if="latest.length" class="p-block">
      <header class="p-block__head">
        <h2>Latest scans</h2>
        <button type="button" @click="router.push('/scans')">See all</button>
      </header>
      <PScanLines :scans="latest" @open="openScan" />
    </section>
  </template>
</template>
