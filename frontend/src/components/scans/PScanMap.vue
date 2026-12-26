<script setup lang="ts">
/**
 * The scan as a path from left to right: the site, its pages, the ideas
 * about each page and what testing them gave (`utils/scanMap.ts`). The
 * line to the page the last request went to, and to the idea being
 * tested, moves. Pointing at something lights its whole path until the
 * pointer leaves it; a page
 * narrows the requests, an idea opens the research. A page with findings
 * carries their number in the colour of the worst. It opens
 * with everything in view: as tall as what it shows, or with `fill` scaled
 * to the room it is given. From there it is a canvas to zoom and drag.
 */

import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { ScanResearch } from '@/api/researchTypes'
import PIcon from '@/components/atoms/PIcon.vue'
import { useCanvasCamera } from '@/composables/useCanvasCamera'
import { t, tn } from '@/i18n'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import { scanFindings } from '@/utils/scanFindings'
import { CLOSEST, FARTHEST } from '@/utils/camera'
import { scanMap } from '@/utils/scanMap'
import type { Severity } from '@/types'
import type { SiteNode } from '@/utils/scanSite'

interface Props {
  scanId:   number
  tree:     SiteNode[]
  research: ScanResearch | null
  at:       string | null
  picked:   string | null
  live:     boolean
  fill?:    boolean
}

interface Line {
  key:  string
  path: string
  ends: string[]
  tone: string
  on:   boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ pick: [key: string]; idea: [id: number] }>()

const HEAD = 34

const PAD = 14

const SHORTEST = 380

const NARROWEST = 470

const LARGEST = 1.4

const WITH_IDEAS = 1000

const WITHOUT_IDEAS = 640

const box = ref<HTMLElement | null>(null)
const size = ref<{ width: number; height: number }>({ width: 820, height: 420 })
const pointer = ref<string | null>(null)

const { camera, dragging, easing, home, zoomIn, zoomOut, fit } = useCanvasCamera(box)

watch(() => props.fill, fit)

const scans = useScansStore()
const findings = useFindingsStore()

const found = computed(() => {
  const scan = scans.items.find((item) => item.id === props.scanId)

  return scan ? scanFindings(scan, findings.items) : []
})

const map = computed(() => scanMap(props.tree, props.research?.hypotheses ?? [], props.research?.steps ?? [], props.live, found.value))

const needed = computed<number>(() => map.value.height + HEAD + PAD * 2)
const scale = computed<number>(() => (props.fill
  ? Math.min(LARGEST, size.value.height / needed.value, size.value.width / (map.value.ideas.length ? WITH_IDEAS : size.value.width < WITHOUT_IDEAS ? NARROWEST : WITHOUT_IDEAS))
  : Math.min(1, size.value.width / NARROWEST)))
const width = computed<number>(() => size.value.width / scale.value)
const height = computed<number>(() => (props.fill ? size.value.height / scale.value : Math.max(SHORTEST, needed.value)))
const top = computed<number>(() => HEAD + (height.value - HEAD - map.value.height) / 2)

/**
 * Where the columns start and how wide they are. Without ideas the pages
 * are as wide as the longest of them needs and the whole sits in the
 * middle; with ideas, what is left over goes between the columns.
 */
const columns = computed(() => {
  const all = width.value
  const wide = all >= 720
  const site = wide ? 128 : 92

  if (!map.value.ideas.length) {
    const gap = wide ? 88 : 22
    const longest = Math.max(0, ...map.value.pages.map((item) => item.name.length + (item.params[0]?.length ?? -2) + 2 + (item.found ? 5 : 0)))
    const pageWidth = Math.min(520, all - 36 - site - gap, Math.max(220, longest * 7.5 + 36))
    const start = Math.max(16, (all - site - gap - pageWidth) / 2)

    return { start, site, page: start + site + gap, pageWidth, idea: 0, ideaWidth: 0, proof: 0, proofWidth: 0 }
  }

  const pageWidth = Math.min(260, Math.max(wide ? 156 : 120, all * 0.17))
  const ideaWidth = Math.min(560, Math.max(170, all * 0.36))
  const proofWidth = wide ? 124 : 0
  const gap = Math.max(24, (all - 32 - site - pageWidth - ideaWidth - proofWidth) / (wide ? 3 : 2))
  const page = 16 + site + gap
  const idea = page + pageWidth + gap

  return { start: 16, site, page, pageWidth, idea, ideaWidth, proof: wide ? idea + ideaWidth + gap : 0, proofWidth }
})

const hub = computed<number>(() => columns.value.start + columns.value.site / 2)

function curve(fromX: number, fromY: number, toX: number, toY: number): string {
  const middle = (fromX + toX) / 2

  return `M${fromX},${fromY} C${middle},${fromY} ${middle},${toY} ${toX},${toY}`
}

const lines = computed<Line[]>(() => {
  const { page, pageWidth, idea, ideaWidth, proof } = columns.value
  const sites = new Map(map.value.sites.map((site) => [site.key, top.value + site.y]))
  const pages = new Map(map.value.pages.map((item) => [item.key, top.value + item.y]))
  const siteOf = (key: string): string => map.value.sites.find((site) => key === site.key || key.startsWith(`${site.key}/`))!.key
  const found: Line[] = []

  for (const item of map.value.pages) {
    const site = siteOf(item.key)

    found.push({ key: item.key, path: curve(hub.value + 22, sites.get(site)!, page, pages.get(item.key)!), ends: [site, item.key], tone: 'page', on: props.at === item.key })
  }

  if (map.value.hidden) {
    const { site, y } = map.value.hidden

    found.push({ key: 'hidden', path: curve(hub.value + 22, sites.get(site)!, page, top.value + y), ends: [site, 'hidden'], tone: 'page', on: lit.value })
  }

  for (const item of map.value.ideas) {
    const y = top.value + item.y
    const own = pages.get(item.page)
    const start = own === undefined ? curve(hub.value + 22, sites.get(siteOf(item.page))!, idea, y) : curve(page + pageWidth, own, idea, y)

    found.push({ key: `idea:${item.id}`, path: start, ends: [item.page, `idea:${item.id}`], tone: item.tone, on: item.tone === 'testing' })

    if (proof) {
      found.push({ key: `proof:${item.id}`, path: curve(idea + ideaWidth, y, proof, y), ends: [`idea:${item.id}`, `proof:${item.id}`], tone: item.requests || item.tone !== 'idea' ? item.tone : 'none', on: item.tone === 'testing' })
    }
  }

  return found
})

const lit = computed<boolean>(() => props.at !== null && !!map.value.hidden?.keys.includes(props.at))

function pathOfPage(key: string): string[] {
  const ideas = map.value.ideas.filter((item) => item.page === key)

  return [...map.value.sites.filter((site) => key.startsWith(site.key)).map((site) => site.key), key, ...ideas.flatMap((item) => [`idea:${item.id}`, `proof:${item.id}`])]
}

function pathOfIdea(id: number, page: string): string[] {
  return [...map.value.sites.filter((site) => page.startsWith(site.key)).map((site) => site.key), page, `idea:${id}`, `proof:${id}`]
}

/**
 * What is lit: the path of the page or idea under the pointer or the
 * keyboard. Nothing once it has left the map, as in a running scan.
 */
const pointed = computed<string[] | null>(() => {
  const page = map.value.pages.find((item) => item.key === pointer.value)
  const idea = map.value.ideas.find((item) => `idea:${item.id}` === pointer.value)

  return page ? pathOfPage(page.key) : idea ? pathOfIdea(idea.id, idea.page) : null
})

/**
 * A click focuses too, but only the keyboard's focus lights a path.
 */
function focused(event: FocusEvent, key: string): void {
  if ((event.target as HTMLElement).matches(':focus-visible')) {
    pointer.value = key
  }
}

const dim = (key: string): boolean => pointed.value !== null && !pointed.value.includes(key)
const place = (x: number, y: number, wide: number) => ({ width: `${wide}px`, transform: `translate(${x}px, ${top.value + y}px) translateY(-50%)` })

const observer = new ResizeObserver(([entry]) => {
  if (entry) {
    size.value = { width: entry.contentRect.width, height: entry.contentRect.height }
  }
})

onMounted(() => box.value && observer.observe(box.value))
onBeforeUnmount(() => observer.disconnect())
</script>

<template>
  <div
    ref="box"
    class="p-scan-map"
    :class="{ 'is-dragging': dragging, 'is-easing': easing, 'is-fill': fill }"
    :style="{ 'height': fill ? undefined : `${height * scale}px`, '--x': `${camera.x}px`, '--y': `${camera.y}px`, '--k': camera.k }"
  >
    <p v-if="!map.sites.length" class="p-scan-map__empty">{{ t('scans.live.noPages') }}</p>

    <div v-else class="p-scan-map__field" :style="{ width: `${width}px`, height: `${height}px`, transform: `translate(${camera.x}px, ${camera.y}px) scale(${scale * camera.k})` }">
      <div class="p-scan-map__heads" aria-hidden="true">
        <span :style="{ left: `${columns.start}px`, width: `${columns.site}px`, textAlign: 'center' }">{{ t('scans.live.site') }}</span>
        <span :style="{ left: `${columns.page}px` }">{{ t('scans.live.pages') }}</span>
        <span v-if="columns.idea" :style="{ left: `${columns.idea}px` }">{{ t('scans.live.ideas') }}</span>
        <span v-if="columns.proof" :style="{ left: `${columns.proof}px` }">{{ t('scans.live.proof') }}</span>
      </div>

      <svg :width="width" :height="height" aria-hidden="true">
        <g v-for="line in lines" :key="line.key" :class="[`is-${line.tone}`, { 'is-dim': line.ends.some(dim), 'is-lit': pointed && !line.ends.some(dim) }]">
          <path :d="line.path" />
          <path v-if="line.on && live" class="p-scan-map__flow" :d="line.path" pathLength="100" />
        </g>
      </svg>

      <div v-for="site in map.sites" :key="site.key" class="p-scan-map__site" :class="{ 'is-dim': dim(site.key), 'is-live': live }" :style="{ width: `${columns.site}px`, transform: `translate(${columns.start}px, ${top + site.y - 22}px)` }">
        <i><PIcon name="globe" :size="19" /></i>
        <span :title="site.name">{{ site.name }}</span>
      </div>

      <button
        v-for="page in map.pages"
        :key="page.key"
        type="button"
        class="p-scan-map__page"
        :class="{ 'is-dim': dim(page.key), 'is-at': at === page.key, 'is-picked': picked === page.key, 'is-plain': !page.ideas && !page.params.length && !page.found }"
        :style="place(columns.page, page.y, columns.pageWidth)"
        :aria-pressed="picked === page.key"
        :title="page.name"
        @pointerenter="pointer = page.key"
        @pointerleave="pointer = null"
        @focus="focused($event, page.key)"
        @blur="pointer = null"
        @click="emit('pick', page.key)"
      >
        <span>{{ page.name }}</span>
        <small v-if="page.params.length" :title="page.params.join(', ')">?{{ page.params[0] }}<template v-if="page.params.length > 1"> +{{ page.params.length - 1 }}</template></small>
        <b v-if="page.found" :style="{ '--tone': `var(--sev-${page.found.worst.toLowerCase()})` }" :title="tn('scans.page.found', page.found.count)">{{ page.found.count }}<span class="sr-only"> {{ t(`menus.enums.${page.found.worst.toLowerCase() as Lowercase<Severity>}`) }}</span></b>
      </button>

      <p v-if="map.hidden" class="p-scan-map__rest" :class="{ 'is-dim': dim('hidden'), 'is-at': lit }" :style="place(columns.page, map.hidden.y, columns.pageWidth)">{{ tn('scans.live.morePages', map.hidden.keys.length) }}</p>

      <button
        v-for="idea in map.ideas"
        :key="idea.id"
        type="button"
        class="p-scan-map__idea"
        :class="[`is-${idea.tone}`, { 'is-short': idea.short, 'is-dim': dim(`idea:${idea.id}`) }]"
        :style="place(columns.idea, idea.y, columns.ideaWidth)"
        :title="idea.because ? `${idea.text}\n\n${idea.because}` : idea.text"
        @pointerenter="pointer = `idea:${idea.id}`"
        @pointerleave="pointer = null"
        @focus="focused($event, `idea:${idea.id}`)"
        @blur="pointer = null"
        @click="emit('idea', idea.id)"
      >
        <span>{{ idea.text }}</span>
        <span class="sr-only">{{ t(`scans.research.state.${idea.state}`) }}</span>
      </button>

      <template v-if="columns.proof">
        <p v-for="idea in map.ideas" :key="`proof:${idea.id}`" class="p-scan-map__proof" :class="[`is-${idea.tone}`, { 'is-short': idea.short, 'is-dim': dim(`proof:${idea.id}`) }]" :title="idea.requests ? tn('scans.live.sentFor', idea.requests) : undefined" :style="place(columns.proof, idea.y, columns.proofWidth)">
          <b>{{ t(`scans.research.state.${idea.state}`) }}</b>
          <small v-if="idea.requests && !idea.short">{{ tn('scans.live.sentFor', idea.requests) }}</small>
        </p>
      </template>
    </div>

    <div v-if="map.sites.length" class="p-scan-map__zoom" data-still>
      <button v-if="!home" type="button" @click="fit">{{ t('scans.live.fit') }}</button>
      <button type="button" :disabled="camera.k <= FARTHEST" :aria-label="t('scans.live.zoomOut')" :title="t('scans.live.zoomOut')" @click="zoomOut">−</button>
      <output>{{ Math.round(camera.k * 100) }}%</output>
      <button type="button" :disabled="camera.k >= CLOSEST" :aria-label="t('scans.live.zoomIn')" :title="t('scans.live.zoomIn')" @click="zoomIn">+</button>
    </div>
  </div>
</template>

<style scoped src="./scan-map.css"></style>
