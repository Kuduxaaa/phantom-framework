<script setup lang="ts">
/**
 * What a browser session shows now, refreshed about once a second while
 * the page is on screen. After taking over, clicks, typing and scrolling
 * go to the page. An agent's work is only watched. The page always fits
 * the view whole, at the screen's pixel density.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useDocumentVisibility, useElementSize, useIntervalFn, watchDebounced } from '@vueuse/core'
import type { BrowserInputEvent, BrowserSeat } from '@/api/driveTypes'
import { driveApi } from '@/api/resources'
import PButton from '@/components/atoms/PButton.vue'
import { useUiStore } from '@/stores/ui'
import { forwardedKey } from '@/utils/browserSteps'

interface Props {
  seat:    BrowserSeat
}

const props = defineProps<Props>()
const emit = defineEmits<{ take: []; shape: [picture: { width: number; height: number }, room: { width: number; height: number }] }>()

const EVERY_MS = 900

const ui = useUiStore()
const visibility = useDocumentVisibility()

const root = ref<HTMLElement | null>(null)
const image = ref<HTMLImageElement | null>(null)
const { width, height } = useElementSize(root)

const picture = ref<string | null>(null)
const loading = ref<boolean>(false)
let wheel = 0

const mine = computed<boolean>(() => props.seat.holder === 'user')

async function refresh(): Promise<void> {
  if (loading.value || visibility.value !== 'visible' || !props.seat.live || width.value === 0) {
    return
  }

  loading.value = true
  const { seat } = props

  try {
    const blob = await driveApi.screen(seat.name, {
      width:  Math.min(3840, Math.max(320, Math.round(width.value))),
      height: Math.min(2160, Math.max(240, Math.round(height.value))),
      scale:  Math.min(3, Math.max(1, window.devicePixelRatio)),
    })

    if (seat.name === props.seat.name) {
      drop()
      picture.value = URL.createObjectURL(blob)
    }
  } catch {
    // The page is between two addresses; the next round shows it.
  } finally {
    loading.value = false
  }
}

/**
 * Say how the page is shaped, so a window of its own can follow.
 */
function onPicture(): void {
  if (image.value) {
    emit('shape', { width: image.value.naturalWidth, height: image.value.naturalHeight }, { width: width.value, height: height.value })
  }
}

function drop(): void {
  if (picture.value) {
    URL.revokeObjectURL(picture.value)
  }

  picture.value = null
}

async function send(event: BrowserInputEvent): Promise<void> {
  try {
    await driveApi.input(props.seat.name, event)
    await refresh()
  } catch (error) {
    ui.fail(error)
  }
}

function at(event: MouseEvent): { x: number; y: number } {
  const box = (image.value ?? (event.currentTarget as HTMLElement)).getBoundingClientRect()
  const inside = (value: number): number => Math.min(1, Math.max(0, value))

  return { x: inside((event.clientX - box.left) / box.width), y: inside((event.clientY - box.top) / box.height) }
}

function onClick(event: MouseEvent): void {
  if (mine.value && event.detail > 0) {
    ;(event.currentTarget as HTMLElement).focus()
    void send({ kind: 'click', ...at(event) })
  }
}

function onKey(event: KeyboardEvent): void {
  const key = mine.value ? forwardedKey(event) : null

  if (key) {
    event.preventDefault()
    event.stopPropagation()
    void send(key)
  }
}

/**
 * Text that comes without a key press: an emoji picker, dictation or an
 * input method. Left alone, it lands in the last field that had focus.
 */
function onText(event: Event): void {
  const text = (event as InputEvent).data ?? ''

  event.preventDefault()

  if (mine.value && text) {
    void send({ kind: 'text', text })
  }
}

function onPaste(event: ClipboardEvent): void {
  const text = event.clipboardData?.getData('text') ?? ''

  if (mine.value && text) {
    event.preventDefault()
    void send({ kind: 'text', text })
  }
}

function onWheel(event: WheelEvent): void {
  if (!mine.value) {
    return
  }

  event.preventDefault()
  const first = wheel === 0
  wheel += event.deltaY

  if (first) {
    const point = at(event)

    setTimeout(() => {
      const dy = Math.max(-5000, Math.min(5000, wheel))

      wheel = 0
      void send({ kind: 'scroll', ...point, dy })
    }, 120)
  }
}

useIntervalFn(refresh, EVERY_MS)
watchDebounced([width, height], refresh, { debounce: 150 })

watch(() => [props.seat.name, props.seat.live], () => {
  drop()
  void refresh()
}, { immediate: true })

onBeforeUnmount(drop)
</script>

<template>
  <div ref="root" class="p-screen" :class="{ 'is-mine': mine }">
    <button
      v-if="picture"
      type="button"
      class="p-screen__view"
      :aria-label="mine ? 'The page. Clicks and typing go to it.' : 'The page, view only'"
      @click="onClick"
      @keydown="onKey"
      @beforeinput="onText"
      @paste="onPaste"
      @wheel="onWheel"
    >
      <img ref="image" :src="picture" alt="" draggable="false" @load="onPicture">
    </button>
    <div v-else-if="seat.live" class="p-screen__wait" role="status">Waiting for the page…</div>
    <div v-else class="p-screen__wait">
      <strong>Nothing to watch yet</strong>
      <span>Type an address above, or ask the agent to have a look.</span>
    </div>

    <div v-if="seat.holder === 'agent'" class="p-screen__bar">
      <span class="p-screen__pulse" />
      <span class="p-screen__who">{{ seat.by ?? 'An agent' }} is driving</span>
      <PButton variant="primary" @click="emit('take')">Take over</PButton>
    </div>
  </div>
</template>

<style scoped>
.p-screen {
  position: relative;
  overflow: hidden;
  background: var(--bg);
}

.p-screen__view {
  position: absolute;
  inset: 0;
  display: grid;
  place-items: center;
  width: 100%;
  height: 100%;
  min-height: 0;
  padding: 0;
  cursor: default;
}

.p-screen.is-mine .p-screen__view {
  cursor: pointer;
}

.p-screen__view:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-screen__view img {
  display: block;
  max-width: 100%;
  max-height: 100%;
  min-height: 0;
}

.p-screen__wait {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
  width: 100%;
  height: 100%;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-screen__wait strong {
  font-size: var(--t-lg);
  font-weight: 500;
  color: var(--fg);
}

.p-screen__bar {
  position: absolute;
  bottom: 14px;
  left: 50%;
  display: flex;
  align-items: center;
  gap: 10px;
  max-width: calc(100% - 24px);
  padding: 6px 6px 6px 14px;
  border-radius: var(--r-2);
  background: var(--surface);
  box-shadow: 0 0 0 1px var(--line-strong), 0 12px 32px rgb(0 0 0 / 35%);
  font-size: var(--t-base);
  transform: translateX(-50%);
}

.p-screen__bar :deep(button) {
  border-radius: var(--r-2);
}

.p-screen__who {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-screen__pulse {
  flex-shrink: 0;
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--ok);
  animation: p-screen-pulse 1.6s var(--ease) infinite;
}

@keyframes p-screen-pulse {
  50% { opacity: 0.35; }
}

@media (prefers-reduced-motion: reduce) {
  .p-screen__pulse { animation: none; }
}
</style>
