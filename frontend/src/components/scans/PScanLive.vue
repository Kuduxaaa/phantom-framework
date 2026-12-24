<script setup lang="ts">
/**
 * A scan at work: what it is doing now and why, how fast it goes, the
 * map from the site to what was proved, and the tree of the site beside
 * the requests as they go out. The map can fill the screen. Choosing a page in the tree or the map narrows the requests to it.
 * A finished scan keeps the site and its last requests.
 */

import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import type { ScanTraffic, SitePage } from '@/api/trafficTypes'
import type { ScanLogLine } from '@/api/types'
import type { Hypothesis, ScanResearch } from '@/api/researchTypes'
import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import { t } from '@/i18n'
import { doingNow, plainRefs } from '@/utils/scanResearch'
import { isNamed, nearest, pace, siteTree, type SiteNode } from '@/utils/scanSite'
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

const fullButton = ref<HTMLButtonElement | null>(null)
const full = ref<boolean>(false)

let ticker: number | undefined

const pages = computed<SitePage[]>(() => props.traffic.pages.filter((page) => isNamed(page.url)))
const tree = computed<SiteNode[]>(() => siteTree(pages.value))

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

const ideas = computed<Map<string, Hypothesis[]>>(() => {
  const found = new Map<string, Hypothesis[]>()

  for (const item of props.research?.hypotheses ?? []) {
    const key = item.url && nearest(item.url, places.value)

    if (key) {
      found.set(key, [...(found.get(key) ?? []), item])
    }
  }

  return found
})

const doing = computed<{ title: string; text: string } | null>(() => {
  if (!props.live && !props.paused) {
    return null
  }

  const stage = props.stages.find((item) => item.state === 'running')
  const said = props.lines[props.lines.length - 1]?.text ?? ''

  if (stage?.name === 'research' && props.research) {
    const step = doingNow(props.research)

    return { title: plainRefs(step?.item?.statement ?? t('scans.research.looking')), text: plainRefs(step?.step?.why ?? step?.item?.because ?? '') }
  }

  return { title: stage?.title ?? t('scans.live.starting'), text: said }
})

const bars = computed<number[]>(() => pace(props.traffic.requests, now.value))
const peak = computed<number>(() => Math.max(1, ...bars.value))
const inputs = computed<number>(() => pages.value.reduce((sum, page) => sum + page.params.length, 0))

const shown = computed(() => (picked.value === null
  ? props.traffic.requests
  : props.traffic.requests.filter((row) => {
      const key = nearest(row.url, places.value)

      return key === picked.value || key?.startsWith(`${picked.value}/`)
    })))

const why = computed<Map<number, string>>(() => new Map((props.research?.steps ?? []).filter((step) => step.flow_id !== null).map((step) => [step.flow_id!, plainRefs(step.why)])))

function pick(key: string): void {
  picked.value = picked.value === key ? null : key
}

/**
 * Lay the map over the whole window, or put it back.
 */
async function setFull(on: boolean): Promise<void> {
  full.value = on
  await nextTick()
  fullButton.value?.focus({ preventScroll: true })
}

function onKey(event: KeyboardEvent): void {
  if (full.value && event.key === 'Escape') {
    event.stopPropagation()
    void setFull(false)
  }
}

onMounted(() => {
  window.addEventListener('keydown', onKey, true)
  ticker = window.setInterval(() => props.live && (now.value = Date.now() / 1000), 1000)
})

onBeforeUnmount(() => {
  window.clearInterval(ticker)
  window.removeEventListener('keydown', onKey, true)
})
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
        <div><dt>{{ t('scans.live.pages') }}</dt><dd>{{ pages.length.toLocaleString() }}</dd></div>
        <div><dt>{{ t('scans.live.parameters') }}</dt><dd>{{ inputs.toLocaleString() }}</dd></div>
      </dl>
    </header>

    <Teleport to="body" :disabled="!full">
      <section class="p-live__map" :class="{ 'is-full': full }" :role="full ? 'dialog' : undefined" :aria-modal="full || undefined" :aria-label="t('scans.live.map')">
        <h3>
          {{ t('scans.live.map') }}
          <button ref="fullButton" type="button" class="p-live__full" @click="setFull(!full)">{{ t(full ? 'scans.live.exitFull' : 'scans.live.full') }}</button>
        </h3>
        <PScanMap :tree="tree" :research="research" :live="live" :at="at" :picked="picked" :fill="full" @pick="pick" @idea="emit('research')" />
      </section>
    </Teleport>

    <div class="p-live__site">
      <section :aria-label="t('scans.live.site')">
        <h3>{{ t('scans.live.site') }}</h3>
        <PScanTree :tree="tree" :ideas="ideas" :live="live" :at="at" :picked="picked" @pick="pick" />
      </section>
      <section class="p-live__sent" :aria-label="t('scans.live.stream')">
        <h3>
          {{ t('scans.live.stream') }}
          <button v-if="picked" type="button" @click="picked = null">{{ picked }}<PIcon name="close" :size="11" /><span class="sr-only">{{ t('scans.live.clear') }}</span></button>
        </h3>
        <PScanRequests :requests="shown" :why="why" />
      </section>
    </div>
  </section>
</template>

<style scoped src="./scan-live.css"></style>
