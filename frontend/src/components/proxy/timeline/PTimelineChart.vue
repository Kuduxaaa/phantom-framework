<script setup lang="ts">
/**
 * The timeline plot: stacked success and error bars per bucket, average
 * latency as dots, the brushed selection and the hover cursor.
 *
 * The wheel zooms the window (`v-model:view`) around the pointer, dragging
 * brushes a time range (`v-model:selection`), and hovering a bucket shows
 * its numbers in a tooltip.
 */

import { useElementSize } from '@vueuse/core'
import { computed, ref } from 'vue'
import PTimelineTip from './PTimelineTip.vue'
import {
  latencyPoints,
  pxToTime,
  timeToPx,
  timelineTicks,
  zoomWindow,
  TIMELINE_BUCKETS,
  type LatencyPoint,
  type TimelineBucket,
  type TimelineRange,
  type TimelineTick,
} from '@/utils/timeline'

interface Props {
  buckets:     TimelineBucket[]
  windowRange: TimelineRange
  extent:      TimelineRange
}

const props = defineProps<Props>()

const view = defineModel<TimelineRange | null>('view', { required: true })
const selection = defineModel<TimelineRange | null>('selection', { required: true })

const HEIGHT = 220
const PAD_TOP = 14
const PAD_BOTTOM = 26

const frame = ref<HTMLElement | null>(null)
const { width } = useElementSize(frame)

const hover = ref<number | null>(null)
const brushFrom = ref<number | null>(null)

const plotHeight = HEIGHT - PAD_TOP - PAD_BOTTOM

const barWidth = computed<number>(() => Math.max(1, width.value / TIMELINE_BUCKETS))

const peak = computed<number>(() => Math.max(1, ...props.buckets.map((bucket) => bucket.ok + bucket.errors)))

const latencyDots = computed<LatencyPoint[]>(() => latencyPoints(props.buckets, barWidth.value, { top: PAD_TOP, height: plotHeight }))

const ticks = computed<TimelineTick[]>(() => timelineTicks(props.windowRange, width.value))

const hovered = computed<TimelineBucket | null>(() => (hover.value === null ? null : (props.buckets[hover.value] ?? null)))

const x = (time: number): number => timeToPx(time, props.windowRange, width.value)
const timeAt = (px: number): number => pxToTime(px, props.windowRange, width.value)

function pointerX(event: PointerEvent | WheelEvent): number {
  const rect = frame.value?.getBoundingClientRect()

  return rect ? event.clientX - rect.left : 0
}

function onWheel(event: WheelEvent): void {
  event.preventDefault()
  view.value = zoomWindow(props.windowRange, props.extent, timeAt(pointerX(event)), event.deltaY > 0)
}

function onPointerDown(event: PointerEvent): void {
  if (event.button !== 0) {
    return
  }

  brushFrom.value = timeAt(pointerX(event))
  selection.value = null
  ;(event.currentTarget as HTMLElement).setPointerCapture(event.pointerId)
}

function onPointerMove(event: PointerEvent): void {
  const px = pointerX(event)

  hover.value = Math.min(TIMELINE_BUCKETS - 1, Math.max(0, Math.floor(px / barWidth.value)))

  if (brushFrom.value !== null) {
    const now = timeAt(px)

    selection.value = { start: Math.min(brushFrom.value, now), end: Math.max(brushFrom.value, now) }
  }
}

function onPointerUp(): void {
  const span = props.windowRange.end - props.windowRange.start

  if (brushFrom.value !== null && selection.value && selection.value.end - selection.value.start < span / 200) {
    selection.value = null
  }

  brushFrom.value = null
}
</script>

<template>
  <div
    ref="frame"
    class="p-timeline-chart"
    @wheel="onWheel"
    @pointerdown="onPointerDown"
    @pointermove="onPointerMove"
    @pointerup="onPointerUp"
    @pointerleave="hover = null"
  >
    <svg :width="width" :height="HEIGHT" role="img" aria-label="Requests over time">
      <line
        v-for="step in 4"
        :key="step"
        :x1="0"
        :x2="width"
        :y1="PAD_TOP + (plotHeight * (step - 1)) / 3"
        :y2="PAD_TOP + (plotHeight * (step - 1)) / 3"
        class="p-timeline-chart__grid"
      />

      <g v-for="(bucket, index) in buckets" :key="index">
        <rect
          v-if="bucket.ok"
          :x="index * barWidth + 1"
          :width="Math.max(1, barWidth - 2)"
          :y="PAD_TOP + plotHeight - ((bucket.ok + bucket.errors) / peak) * plotHeight"
          :height="(bucket.ok / peak) * plotHeight"
          rx="2"
          class="p-timeline-chart__bar"
          :class="{ 'is-hover': hover === index }"
        />
        <rect
          v-if="bucket.errors"
          :x="index * barWidth + 1"
          :width="Math.max(1, barWidth - 2)"
          :y="PAD_TOP + plotHeight - (bucket.errors / peak) * plotHeight"
          :height="(bucket.errors / peak) * plotHeight"
          rx="2"
          class="p-timeline-chart__bar is-err"
        />
      </g>

      <circle
        v-for="dot in latencyDots"
        :key="`lat-${dot.index}`"
        :cx="dot.x"
        :cy="dot.y"
        :r="hover === dot.index ? 4 : 2.5"
        class="p-timeline-chart__latency"
      />

      <rect
        v-if="selection"
        :x="x(selection.start)"
        :y="PAD_TOP - 6"
        :width="Math.max(1, x(selection.end) - x(selection.start))"
        :height="plotHeight + 6"
        rx="4"
        class="p-timeline-chart__brush"
      />

      <line
        v-if="hover !== null"
        :x1="(hover + 0.5) * barWidth"
        :x2="(hover + 0.5) * barWidth"
        :y1="PAD_TOP"
        :y2="PAD_TOP + plotHeight"
        class="p-timeline-chart__cursor"
      />

      <text
        v-for="tick in ticks"
        :key="tick.px"
        :x="Math.min(Math.max(tick.px, 24), width - 24)"
        :y="HEIGHT - 6"
        text-anchor="middle"
        class="p-timeline-chart__tick"
      >{{ tick.text }}</text>
    </svg>

    <PTimelineTip
      v-if="hovered && hover !== null"
      :bucket="hovered"
      :left="Math.min(Math.max((hover + 0.5) * barWidth, 90), width - 90)"
    />
  </div>
</template>

<style scoped>
.p-timeline-chart {
  position: relative;
  cursor: crosshair;
  touch-action: none;
  user-select: none;
}

.p-timeline-chart svg {
  display: block;
}

.p-timeline-chart__grid {
  stroke: var(--line-soft);
}

.p-timeline-chart__bar {
  fill: var(--chart-bar);
  transition: fill var(--dur-fast) var(--ease);
}

.p-timeline-chart__bar.is-hover {
  fill: var(--chart-bar-hot);
}

.p-timeline-chart__bar.is-err {
  fill: var(--err);
  opacity: 0.85;
}

.p-timeline-chart__latency {
  fill: var(--accent);
  stroke: var(--surface-2);
  stroke-width: 1.5;
  transition: r var(--dur-fast) var(--ease-out);
}

.p-timeline-chart__brush {
  fill: var(--accent-soft);
  stroke: var(--accent-strong);
}

.p-timeline-chart__cursor {
  stroke: var(--line-strong);
  stroke-dasharray: 3 3;
}

.p-timeline-chart__tick {
  font-size: var(--t-xs);
  fill: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}
</style>
