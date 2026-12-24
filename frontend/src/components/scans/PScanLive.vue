<script setup lang="ts">
/**
 * A scan at work: what it is doing now and why, how fast it goes, the
 * site as it is found (a tree beside a map), and the requests as they go
 * out. Choosing a page in the tree or the map narrows the requests to it.
 * A finished scan keeps the site and its last requests.
 */

import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { ScanTraffic } from '@/api/trafficTypes'
import type { ScanLogLine } from '@/api/types'
import type { ScanResearch } from '@/api/researchTypes'
import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import { t } from '@/i18n'
import { doingNow } from '@/utils/scanResearch'
import { nearest, pace, siteTree, type SiteNode } from '@/utils/scanSite'
import type { ScanStage } from '@/utils/scanStages'
import PScanMap from './PScanMap.vue'
import PScanRequests from './PScanRequests.vue'
import PScanTree from './PScanTree.vue'

interface Props {
  traffic:  ScanTraffic
  research: ScanResearch | null
  stages:   ScanStage[]
  lines:    ScanLogLine[]
  live:     boolean
  paused:   boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ research: [] }>()

const picked = ref<string | null>(null)
const now = ref<number>(Date.now() / 1000)

let ticker: number | undefined

const tree = computed<SiteNode[]>(() => siteTree(props.traffic.pages))

const places = computed<Set<string>>(() => {
  const found = new Set<string>()
  const walk = (nodes: SiteNode[]): void => nodes.forEach((node) => (found.add(node.key), walk(node.children)))

  walk(tree.value)

  return found
})

const at = computed<string | null>(() => {
  const last = props.traffic.requests[props.traffic.requests.length - 1]

  return props.live && last ? nearest(last.url, places.value) : null
})

const doing = computed<{ title: string; text: string } | null>(() => {
  if (!props.live && !props.paused) {
    return null
  }

  const stage = props.stages.find((item) => item.state === 'running')
  const said = props.lines[props.lines.length - 1]?.text ?? ''

  if (stage?.name === 'research' && props.research) {
    const step = doingNow(props.research)

    return { title: step?.item?.statement ?? t('scans.research.looking'), text: step?.step?.why ?? step?.item?.because ?? '' }
  }

  return { title: stage?.title ?? t('scans.live.starting'), text: said }
})

const bars = computed<number[]>(() => pace(props.traffic.requests, now.value))
const peak = computed<number>(() => Math.max(1, ...bars.value))
const inputs = computed<number>(() => props.traffic.pages.reduce((sum, page) => sum + page.params.length, 0))

const shown = computed(() => (picked.value === null
  ? props.traffic.requests
  : props.traffic.requests.filter((row) => {
      const key = nearest(row.url, places.value)

      return key === picked.value || key?.startsWith(`${picked.value}/`)
    })))

const why = computed<Map<number, string>>(() => new Map((props.research?.steps ?? []).filter((step) => step.flow_id !== null).map((step) => [step.flow_id!, step.why])))

function pick(key: string): void {
  picked.value = picked.value === key ? null : key
}

onMounted(() => {
  ticker = window.setInterval(() => props.live && (now.value = Date.now() / 1000), 1000)
})

onBeforeUnmount(() => window.clearInterval(ticker))
</script>

<template>
  <section class="p-live">
    <header>
      <div v-if="doing" class="p-live__now" aria-live="polite">
        <PRunningPulse :paused="paused" />
        <p><strong>{{ doing.title }}</strong><span v-if="doing.text">{{ doing.text }}</span></p>
      </div>
      <dl>
        <div v-if="live" class="p-live__pace">
          <dt>{{ t('scans.live.pace') }}</dt>
          <dd aria-hidden="true"><i v-for="(bar, index) in bars" :key="index" :class="{ 'is-on': bar }" :style="{ height: `${bar ? Math.max(12, (bar / peak) * 100) : 4}%` }" /></dd>
        </div>
        <div><dt>{{ t('scans.live.requests') }}</dt><dd>{{ traffic.sent.toLocaleString() }}</dd></div>
        <div><dt>{{ t('scans.live.pages') }}</dt><dd>{{ traffic.pages.length.toLocaleString() }}</dd></div>
        <div><dt>{{ t('scans.live.parameters') }}</dt><dd>{{ inputs.toLocaleString() }}</dd></div>
      </dl>
    </header>

    <div class="p-live__site">
      <section :aria-label="t('scans.live.site')">
        <h3>{{ t('scans.live.site') }}</h3>
        <PScanTree :tree="tree" :at="at" :picked="picked" @pick="pick" />
      </section>
      <section :aria-label="t('scans.live.map')">
        <h3>{{ t('scans.live.map') }}</h3>
        <PScanMap :tree="tree" :ideas="research?.hypotheses ?? []" :at="at" @pick="pick" @idea="emit('research')" />
      </section>
    </div>

    <section class="p-live__sent" :aria-label="t('scans.live.stream')">
      <h3>
        {{ t('scans.live.stream') }}
        <button v-if="picked" type="button" @click="picked = null">{{ picked }}<PIcon name="close" :size="11" /><span class="sr-only">{{ t('scans.live.clear') }}</span></button>
      </h3>
      <PScanRequests :requests="shown" :why="why" />
    </section>
  </section>
</template>

<style scoped src="./scan-live.css"></style>
