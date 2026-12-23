<script setup lang="ts">
/**
 * Vertical drag handle on the edge of a resizable panel.
 *
 * Drag to resize, double-click to restore the default width, or focus it
 * and use the arrow keys (Shift for bigger steps, Enter to collapse when
 * the panel allows it). `edge` says which side of the panel the handle is
 * on: `end` for a panel on the left of it (sidebar), `start` for a panel
 * on the right of it (inspector).
 */

import type { Resizable } from '@/composables/useResizable'

interface Props {
  panel: Resizable
  edge:  'start' | 'end'
  label: string
}

const props = defineProps<Props>()

const STEP = 16
const BIG_STEP = 64

function direction(): number {
  return props.edge === 'end' ? 1 : -1
}

function onPointerDown(event: PointerEvent): void {
  if (event.button !== 0) {
    return
  }

  event.preventDefault()

  const startX = event.clientX
  const startSize = props.panel.collapsed.value ? 0 : props.panel.size.value

  props.panel.dragging.value = true
  document.body.classList.add('is-resizing')

  const onMove = (move: PointerEvent): void => {
    props.panel.drag(startSize + (move.clientX - startX) * direction())
  }

  const onUp = (): void => {
    props.panel.release()
    props.panel.dragging.value = false
    document.body.classList.remove('is-resizing')
    window.removeEventListener('pointermove', onMove)
    window.removeEventListener('pointerup', onUp)
    window.removeEventListener('pointercancel', onUp)
  }

  window.addEventListener('pointermove', onMove)
  window.addEventListener('pointerup', onUp)
  window.addEventListener('pointercancel', onUp)
}

function onKeydown(event: KeyboardEvent): void {
  const step = event.shiftKey ? BIG_STEP : STEP

  if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
    event.preventDefault()

    const sign = event.key === 'ArrowRight' ? 1 : -1

    props.panel.setSize(props.panel.size.value + sign * step * direction())
  }

  if (event.key === 'Enter') {
    event.preventDefault()
    props.panel.toggle()
  }
}
</script>

<template>
  <div
    class="p-resize-handle"
    :class="[`is-${edge}`, { 'is-dragging': panel.dragging.value }]"
    role="separator"
    aria-orientation="vertical"
    :aria-label="label"
    :aria-valuenow="panel.size.value"
    :aria-valuemin="panel.min"
    :aria-valuemax="panel.max"
    tabindex="0"
    @pointerdown="onPointerDown"
    @dblclick="panel.reset()"
    @keydown="onKeydown"
  />
</template>

<style scoped>
.p-resize-handle {
  position: absolute;
  top: 0;
  bottom: 0;
  z-index: 5;
  width: 8px;
  cursor: col-resize;
  touch-action: none;
}

.p-resize-handle.is-end {
  right: -4px;
}

.p-resize-handle.is-start {
  left: -4px;
}

.p-resize-handle::after {
  content: '';
  position: absolute;
  top: 12px;
  bottom: 12px;
  left: 3px;
  width: 2px;
  border-radius: 2px;
  background: var(--focus);
  opacity: 0;
  transform: scaleY(0.6);
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-resize-handle:hover::after,
.p-resize-handle:focus-visible::after,
.p-resize-handle.is-dragging::after {
  opacity: 0.7;
  transform: none;
}

.p-resize-handle:focus-visible {
  outline: none;
}
</style>
