<script setup lang="ts">
/**
 * Draggable divider between two cards laid out in a grid.
 *
 * Sits as the middle track of its parent grid and binds the share of the
 * first card as `v-model` (0 to 1). `orientation` is the line it draws:
 * `horizontal` for cards stacked on top of each other, `vertical` for
 * cards side by side. Dragging measures the parent element; double-click
 * restores `reset`. With `step` it is focusable and the arrow keys move
 * it by that much. The share is announced as a percentage
 * (`aria-valuenow`).
 */

import { ref } from 'vue'

interface Props {
  orientation: 'horizontal' | 'vertical'
  min:         number
  max:         number
  reset:       number
  label:       string
  step?:       number | null
}

const props = withDefaults(defineProps<Props>(), {
  step: null,
})

const ratio = defineModel<number>({ required: true })

const dragging = ref<boolean>(false)

function clamp(value: number): number {
  return Math.min(props.max, Math.max(props.min, value))
}

/**
 * Follow the pointer across the parent grid until the button is released.
 */
function onPointerDown(event: PointerEvent): void {
  const box = (event.currentTarget as HTMLElement).parentElement?.getBoundingClientRect()

  if (!box) {
    return
  }

  const rows = props.orientation === 'horizontal'
  const bodyClass = rows ? 'is-resizing-rows' : 'is-resizing'

  event.preventDefault()
  dragging.value = true
  document.body.classList.add(bodyClass)

  const onMove = (move: PointerEvent): void => {
    ratio.value = clamp(rows ? (move.clientY - box.top) / box.height : (move.clientX - box.left) / box.width)
  }

  const onUp = (): void => {
    dragging.value = false
    document.body.classList.remove(bodyClass)
    window.removeEventListener('pointermove', onMove)
    window.removeEventListener('pointerup', onUp)
  }

  window.addEventListener('pointermove', onMove)
  window.addEventListener('pointerup', onUp)
}

/**
 * Arrow keys along the drag axis move the divider by `step`.
 */
function onKeydown(event: KeyboardEvent): void {
  if (props.step === null) {
    return
  }

  const [back, forward] = props.orientation === 'horizontal' ? ['ArrowUp', 'ArrowDown'] : ['ArrowLeft', 'ArrowRight']

  if (event.key === back || event.key === forward) {
    event.preventDefault()
    ratio.value = clamp(ratio.value + (event.key === forward ? props.step : -props.step))
  }
}
</script>

<template>
  <div
    class="p-split-divider"
    :class="[`is-${orientation}`, { 'is-dragging': dragging, 'is-focusable': step !== null }]"
    role="separator"
    :aria-orientation="orientation"
    :aria-label="label"
    :aria-valuenow="Math.round(ratio * 100)"
    :aria-valuemin="Math.round(min * 100)"
    :aria-valuemax="Math.round(max * 100)"
    :tabindex="step !== null ? 0 : undefined"
    @pointerdown="onPointerDown"
    @dblclick="ratio = reset"
    @keydown="onKeydown"
  />
</template>

<style scoped>
.p-split-divider {
  position: relative;
}

.p-split-divider.is-horizontal {
  cursor: row-resize;
}

.p-split-divider.is-vertical {
  cursor: col-resize;
}

.p-split-divider.is-focusable {
  outline: none;
}

.p-split-divider::after {
  content: '';
  position: absolute;
  left: 50%;
  top: 50%;
  translate: -50% -50%;
  border-radius: 2px;
  background: var(--line-strong);
}

.p-split-divider.is-horizontal::after {
  width: 36px;
  height: 4px;
  transition:
    background-color var(--dur-fast) var(--ease),
    width var(--dur) var(--ease-out);
}

.p-split-divider.is-vertical::after {
  width: 4px;
  height: 36px;
  transition:
    background-color var(--dur-fast) var(--ease),
    height var(--dur) var(--ease-out);
}

.p-split-divider.is-horizontal:hover::after,
.p-split-divider.is-horizontal.is-focusable:focus-visible::after,
.p-split-divider.is-horizontal.is-dragging::after {
  width: 56px;
  background: var(--focus);
}

.p-split-divider.is-vertical:hover::after,
.p-split-divider.is-vertical.is-focusable:focus-visible::after,
.p-split-divider.is-vertical.is-dragging::after {
  height: 56px;
  background: var(--focus);
}
</style>
