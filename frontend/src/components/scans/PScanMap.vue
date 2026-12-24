<script setup lang="ts">
/**
 * The site as it is found, drawn as a map that grows: the host, its
 * folders and pages, and the ideas of the research on the page they are
 * about. The ring is on the place the last request went to. Dragging
 * moves it, a click selects a page. It keeps everything in view until the
 * user moves it.
 */

import { computed, onBeforeUnmount, ref, shallowRef, watch } from 'vue'
import type { Hypothesis } from '@/api/researchTypes'
import PIcon from '@/components/atoms/PIcon.vue'
import { useForceGraph, type ForcePoint, type ForceView } from '@/composables/useForceGraph'
import { t, tn } from '@/i18n'
import { siteMap, type MapPoint, type MapTone, type SiteMap, type SiteNode } from '@/utils/scanSite'

interface Props {
  tree:  SiteNode[]
  ideas: Hypothesis[]
  at:    string | null
}

const props = defineProps<Props>()

const emit = defineEmits<{ pick: [key: string]; idea: [id: number] }>()

type Point = MapPoint & ForcePoint

const COLOUR: Record<MapTone, string> = {
  site:      '--fg',
  folder:    '--fg-muted',
  page:      '--fg-faint',
  input:     '--sev-low',
  idea:      '--sev-info',
  testing:   '--warn',
  confirmed: '--accent',
  settled:   '--fg-disabled',
}

const LEGEND: MapTone[] = ['page', 'input', 'idea', 'testing', 'confirmed']

const canvas = ref<HTMLCanvasElement | null>(null)
const view = shallowRef<SiteMap | null>(null)
const moved = ref<boolean>(false)
const active = computed<string | null>(() => props.at)

let shape = ''
let timer: number | undefined

const present = computed<MapTone[]>(() => LEGEND.filter((tone) => view.value?.points.some((point) => point.tone === tone)))

const { hovered, fit, zoomBy, onDown, onMove, onUp, leave } = useForceGraph<Point>({
  canvas,
  view:       view as unknown as typeof view & { value: ForceView<Point> | null },
  active,
  open:       (point) => (point.key.startsWith('idea:') ? emit('idea', Number(point.key.slice(5))) : emit('pick', point.key)),
  colourOf:   (point) => COLOUR[point.tone],
  earlyLabel: (point) => point.tone === 'site' || point.tone === 'folder' || (view.value?.points.length ?? 0) < 40,
})

/**
 * Redraw when a point came or changed its kind, not for every request. A
 * new point starts at its parent, so it grows out of it.
 */
watch(() => [props.tree, props.ideas], () => {
  const next = siteMap(props.tree, props.ideas)
  const now = next.points.map((point) => `${point.key} ${point.tone}`).join('\n')

  if (now === shape) {
    return
  }

  const before = new Map((view.value?.points ?? []).map((point) => [point.key, point]))

  next.points.forEach((point, index) => {
    const parent = point.parent === null || before.has(point.key) ? undefined : before.get(point.parent)

    if (parent) {
      point.x = (parent.x ?? 0) + Math.cos(index * 2.4) * 12
      point.y = (parent.y ?? 0) + Math.sin(index * 2.4) * 12
    }
  })

  shape = now
  view.value = next.points.length ? next : null
  window.clearTimeout(timer)
  timer = window.setTimeout(() => !moved.value && fit(), 700)
}, { immediate: true })

onBeforeUnmount(() => window.clearTimeout(timer))

function down(event: PointerEvent): void {
  onDown(event)
}

function move(event: PointerEvent): void {
  moved.value ||= event.buttons > 0
  onMove(event)
}

function zoom(factor: number): void {
  moved.value = true
  zoomBy(factor)
}

function whole(): void {
  moved.value = false
  fit()
}
</script>

<template>
  <div class="p-scan-map">
    <canvas
      ref="canvas"
      :class="{ 'is-pointing': hovered }"
      role="img"
      :aria-label="tn('scans.live.mapOf', view?.points.length ?? 0)"
      @pointerdown="down"
      @pointermove="move"
      @pointerup="onUp"
      @pointerleave="leave"
    />

    <p v-if="!view" class="p-scan-map__empty">{{ t('scans.live.noPages') }}</p>

    <ul v-if="present.length" class="p-scan-map__legend">
      <li v-for="tone in present" :key="tone"><i :style="{ background: `var(${COLOUR[tone]})` }" />{{ t(`scans.live.tone.${tone as 'page' | 'input' | 'idea' | 'testing' | 'confirmed'}`) }}</li>
    </ul>

    <div v-if="view" class="p-scan-map__zoom">
      <button type="button" :aria-label="t('scans.live.zoomOut')" :title="t('scans.live.zoomOut')" @click="zoom(1 / 1.3)">−</button>
      <button type="button" :aria-label="t('scans.live.zoomIn')" :title="t('scans.live.zoomIn')" @click="zoom(1.3)"><PIcon name="plus" :size="12" /></button>
      <button type="button" @click="whole">{{ t('scans.live.fit') }}</button>
    </div>
  </div>
</template>

<style scoped>
.p-scan-map {
  position: relative;
  height: 100%;
  min-height: 0;
  overflow: hidden;
  background: radial-gradient(circle at 50% 45%, var(--graph-halo), transparent 60%);
}

.p-scan-map canvas {
  position: absolute;
  inset: 0;
  width: 100%;
  height: 100%;
  cursor: grab;
  touch-action: pan-y;
}

.p-scan-map canvas:active {
  cursor: grabbing;
}

.p-scan-map canvas.is-pointing {
  cursor: pointer;
}

.p-scan-map__empty {
  position: absolute;
  inset: 0;
  display: grid;
  place-items: center;
  margin: 0;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-scan-map__legend {
  position: absolute;
  left: 16px;
  bottom: 12px;
  display: flex;
  flex-wrap: wrap;
  gap: 4px 14px;
  max-width: calc(100% - 150px);
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: 12px;
  color: var(--fg-subtle);
  pointer-events: none;
}

.p-scan-map__legend li {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-scan-map__legend i {
  width: 7px;
  height: 7px;
  border-radius: 50%;
}

.p-scan-map__zoom {
  position: absolute;
  right: 10px;
  bottom: 8px;
  display: flex;
  gap: 2px;
}

.p-scan-map__zoom button {
  display: grid;
  place-items: center;
  min-width: 28px;
  height: 28px;
  padding: 0 7px;
  border-radius: var(--r-2);
  font-size: 12px;
  color: var(--fg-subtle);
}

.p-scan-map__zoom button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-scan-map__zoom button:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
</style>
