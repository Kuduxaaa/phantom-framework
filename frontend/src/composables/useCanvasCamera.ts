/**
 * Look around an element like a canvas: the wheel zooms where the pointer
 * is, dragging moves, two fingers pinch, `+`, `-` and `0` work while
 * something in it has focus. At the closest or farthest the wheel scrolls
 * the page again. A drag that starts on a button does not press it, and
 * whatever the keyboard focuses is brought into view.
 */

import { computed, onBeforeUnmount, onMounted, ref, shallowRef, type Ref } from 'vue'
import { HOME, pan, zoom, type Camera } from '@/utils/camera'

const STEP = 1.35

const SLACK = 4

export function useCanvasCamera(element: Ref<HTMLElement | null>) {
  const camera = shallowRef<Camera>(HOME)
  const dragging = ref<boolean>(false)
  const easing = ref<boolean>(false)
  const home = computed<boolean>(() => camera.value.k === 1 && camera.value.x === 0 && camera.value.y === 0)

  const fingers = new Map<number, { x: number; y: number }>()

  let travelled = 0
  let moved = false

  const box = () => element.value!.getBoundingClientRect()

  function middle(): { x: number; y: number } {
    const { width, height } = box()

    return { x: width / 2, y: height / 2 }
  }

  function zoomBy(factor: number): void {
    easing.value = true
    camera.value = zoom(camera.value, factor, middle(), box())
  }

  function fit(): void {
    easing.value = true
    camera.value = HOME
  }

  function onWheel(event: WheelEvent): void {
    const room = box()
    const lines = event.deltaMode === WheelEvent.DOM_DELTA_LINE ? 16 : 1
    const next = zoom(camera.value, Math.exp(-event.deltaY * lines * (event.ctrlKey ? 0.01 : 0.0015)), { x: event.clientX - room.left, y: event.clientY - room.top }, room)

    if (next.k === camera.value.k && !event.ctrlKey) {
      return
    }

    event.preventDefault()
    easing.value = false
    camera.value = next
  }

  function onDown(event: PointerEvent): void {
    if (event.button !== 0 || (event.target as Element).closest('[data-still]')) {
      return
    }

    if (!fingers.size) {
      travelled = 0
      moved = false
    }

    fingers.set(event.pointerId, { x: event.clientX, y: event.clientY })
  }

  function onMove(event: PointerEvent): void {
    const before = fingers.get(event.pointerId)

    if (!before) {
      return
    }

    const x = event.clientX - before.x
    const y = event.clientY - before.y

    travelled += Math.hypot(x, y)

    if (!moved && travelled < SLACK) {
      return
    }

    if (!moved) {
      moved = true
      dragging.value = true
      easing.value = false
      element.value?.setPointerCapture(event.pointerId)
    }

    const other = [...fingers].find(([id]) => id !== event.pointerId)?.[1]
    const room = box()

    if (other) {
      const was = Math.hypot(before.x - other.x, before.y - other.y)
      const now = Math.hypot(event.clientX - other.x, event.clientY - other.y)
      const at = { x: (event.clientX + other.x) / 2 - room.left, y: (event.clientY + other.y) / 2 - room.top }

      camera.value = pan(zoom(camera.value, was ? now / was : 1, at, room), x / 2, y / 2, room)
    } else {
      camera.value = pan(camera.value, x, y, room)
    }

    fingers.set(event.pointerId, { x: event.clientX, y: event.clientY })
  }

  function onUp(event: PointerEvent): void {
    fingers.delete(event.pointerId)
    dragging.value = fingers.size > 0 && moved
  }

  function onClick(event: MouseEvent): void {
    if (moved && event.detail > 0) {
      event.stopPropagation()
      event.preventDefault()
    }

    moved = false
  }

  function onKey(event: KeyboardEvent): void {
    if (event.ctrlKey || event.metaKey || event.altKey) {
      return
    }

    const does = { '+': () => zoomBy(STEP), '=': () => zoomBy(STEP), '-': () => zoomBy(1 / STEP), '0': fit }[event.key]

    if (does) {
      event.preventDefault()
      event.stopPropagation()
      does()
    }
  }

  function onFocus(event: FocusEvent): void {
    const target = event.target as Element

    if (!target.matches(':focus-visible') || target.closest('[data-still]')) {
      return
    }

    const room = box()
    const place = target.getBoundingClientRect()
    const x = place.left < room.left ? room.left - place.left + 24 : place.right > room.right ? room.right - place.right - 24 : 0
    const y = place.top < room.top ? room.top - place.top + 24 : place.bottom > room.bottom ? room.bottom - place.bottom - 24 : 0

    if (x || y) {
      easing.value = true
      camera.value = pan(camera.value, x, y, room)
    }
  }

  onMounted(() => {
    const root = element.value!

    root.addEventListener('wheel', onWheel, { passive: false })
    root.addEventListener('pointerdown', onDown)
    root.addEventListener('click', onClick, true)
    root.addEventListener('keydown', onKey)
    root.addEventListener('focusin', onFocus)
    window.addEventListener('pointermove', onMove)
    window.addEventListener('pointerup', onUp)
    window.addEventListener('pointercancel', onUp)
  })

  onBeforeUnmount(() => {
    window.removeEventListener('pointermove', onMove)
    window.removeEventListener('pointerup', onUp)
    window.removeEventListener('pointercancel', onUp)
  })

  return { camera, dragging, easing, home, zoomIn: () => zoomBy(STEP), zoomOut: () => zoomBy(1 / STEP), fit }
}
