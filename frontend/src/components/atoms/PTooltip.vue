<script lang="ts">
/**
 * Moment the last tooltip closed, shared by all instances so moving along
 * the icon rail shows the next tooltip without the opening delay.
 */
let lastClosedAt = 0
</script>

<script setup lang="ts">
/**
 * Tooltip with a floating label and optional shortcut hint.
 *
 * The label is rendered in a layer outside the wrapped element, so panels
 * with `overflow: hidden` can never clip it, and it flips to the opposite
 * side when there is no room. It opens after a short delay on hover or
 * keyboard focus, closes on pointer leave, click or Escape, and is linked
 * to the wrapped control through `aria-describedby`.
 */

import { nextTick, onBeforeUnmount, ref, useId } from 'vue'

interface Props {
  label: string
  position?: 'top' | 'right' | 'bottom' | 'left'
  shortcut?: string
}

const props = withDefaults(defineProps<Props>(), {
  position: 'right',
})

defineOptions({ inheritAttrs: false })

const OPEN_DELAY = 300
const WARM_WINDOW = 350
const GAP = 8
const MARGIN = 6

const id = useId()
const open = ref(false)
const root = ref<HTMLElement | null>(null)
const pop = ref<HTMLElement | null>(null)
const coords = ref({ top: 0, left: 0 })

let timer: number | undefined

/**
 * Current UI zoom factor applied to #app (see base.css).
 */
function scale(): number {
  const value = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--ui-scale'))

  return Number.isFinite(value) && value > 0 ? value : 1
}

/**
 * Position the label next to the trigger, flipping and clamping to stay on
 * screen. Coordinates are converted into the zoomed #app space.
 */
function place(): void {
  const anchor = root.value?.firstElementChild ?? root.value
  const label = pop.value

  if (!anchor || !label) {
    return
  }

  const factor = scale()
  const a = anchor.getBoundingClientRect()
  const w = label.offsetWidth * factor
  const h = label.offsetHeight * factor
  const vw = window.innerWidth
  const vh = window.innerHeight

  let side = props.position

  if (side === 'right' && a.right + GAP + w > vw - MARGIN) side = 'left'
  else if (side === 'left' && a.left - GAP - w < MARGIN) side = 'right'
  else if (side === 'bottom' && a.bottom + GAP + h > vh - MARGIN) side = 'top'
  else if (side === 'top' && a.top - GAP - h < MARGIN) side = 'bottom'

  let top = a.top + a.height / 2 - h / 2
  let left = a.left + a.width / 2 - w / 2

  if (side === 'right') left = a.right + GAP
  if (side === 'left') left = a.left - GAP - w
  if (side === 'bottom') top = a.bottom + GAP
  if (side === 'top') top = a.top - GAP - h

  top = Math.min(Math.max(top, MARGIN), vh - h - MARGIN)
  left = Math.min(Math.max(left, MARGIN), vw - w - MARGIN)

  coords.value = { top: top / factor, left: left / factor }
}

function show(): void {
  if (open.value) {
    return
  }

  window.clearTimeout(timer)

  const warm = Date.now() - lastClosedAt < WARM_WINDOW

  timer = window.setTimeout(async () => {
    open.value = true
    root.value?.firstElementChild?.setAttribute('aria-describedby', id)

    await nextTick()
    place()
  }, warm ? 0 : OPEN_DELAY)
}

function hide(): void {
  window.clearTimeout(timer)

  if (open.value) {
    lastClosedAt = Date.now()
  }

  root.value?.firstElementChild?.removeAttribute('aria-describedby')
  open.value = false
}

/**
 * Open on focus only for keyboard focus; a mouse click also focuses its
 * target and must not re-open the label it just closed.
 */
function onFocusIn(event: FocusEvent): void {
  if ((event.target as Element | null)?.matches(':focus-visible')) {
    show()
  }
}

function onKeydown(event: KeyboardEvent): void {
  if (event.key === 'Escape') {
    hide()
  }
}

onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <span
    ref="root"
    v-bind="$attrs"
    class="p-tooltip"
    @pointerenter="show"
    @pointerleave="hide"
    @pointerdown="hide"
    @focusin="onFocusIn"
    @focusout="hide"
    @keydown="onKeydown"
  >
    <slot />
  </span>

  <Teleport to="#app">
    <span
      v-if="open"
      :id="id"
      ref="pop"
      class="p-tooltip__pop"
      role="tooltip"
      :style="{ top: `${coords.top}px`, left: `${coords.left}px` }"
    >
      {{ label }}
      <span v-if="shortcut" class="p-tooltip__kbd">{{ shortcut }}</span>
    </span>
  </Teleport>
</template>

<style scoped>
.p-tooltip {
  position: relative;
  display: inline-flex;
}

.p-tooltip__pop {
  position: fixed;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 4px 8px;
  font-size: var(--t-xs);
  line-height: 1;
  font-weight: 500;
  color: var(--fg);
  background: var(--surface-2);
  border: 1px solid var(--line-strong);
  border-radius: var(--r-1);
  white-space: nowrap;
  box-shadow: var(--shadow-2);
  pointer-events: none;
  z-index: 1000;
}

.p-tooltip__kbd {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  padding: 1px 4px;
  border: 1px solid var(--line-strong);
  border-radius: var(--r-1);
}
</style>
