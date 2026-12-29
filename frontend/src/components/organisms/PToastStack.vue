<script setup lang="ts">
/**
 * Short confirmations and errors raised through the UI store.
 *
 * They rise as pills at the bottom centre of the window, where the eye
 * already is, newest closest to the edge, and are announced politely to
 * screen readers.
 */

import PIcon from '../atoms/PIcon.vue'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'

const ui = useUiStore()

/**
 * Keep a leaving pill where it is and as wide as it is: out of the
 * layout it would be squeezed into the room that is left.
 */
function hold(element: Element): void {
  const pill = element as HTMLElement
  const box = pill.getBoundingClientRect()
  const stack = pill.parentElement?.getBoundingClientRect() ?? box

  pill.style.width = `${box.width}px`
  pill.style.bottom = `${stack.bottom - box.bottom}px`
}
</script>

<template>
  <div class="p-toasts" role="status" aria-live="polite">
    <TransitionGroup name="p-toast" @before-leave="hold">
      <div v-for="toast in ui.toasts" :key="toast.id" class="p-toast" :class="`p-toast--${toast.tone}`">
        <span class="p-toast__icon">
          <PIcon :name="toast.tone === 'danger' ? 'close' : 'check'" :size="12" />
        </span>

        <span class="p-toast__text">{{ toast.text }}</span>

        <button type="button" class="p-toast__close" :aria-label="t('shell.toast.dismiss')" @click="ui.dismiss(toast.id)">
          <PIcon name="close" :size="12" />
        </button>
      </div>
    </TransitionGroup>
  </div>
</template>

<style scoped>
.p-toasts {
  position: fixed;
  inset: auto 0 24px;
  z-index: 900;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  pointer-events: none;
}

.p-toast {
  display: flex;
  align-items: center;
  gap: 10px;
  max-width: min(520px, calc(100vw - 48px));
  min-height: 40px;
  padding: 6px 6px 6px 8px;
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
  background: var(--toast-bg);
  backdrop-filter: blur(16px) saturate(140%);
  -webkit-backdrop-filter: blur(16px) saturate(140%);
  border-radius: var(--r-4);
  box-shadow: var(--shadow-floating);
  pointer-events: auto;
}

.p-toast__icon {
  width: 24px;
  height: 24px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 14%, transparent);
}

.p-toast--danger .p-toast__icon {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 14%, transparent);
}

.p-toast__text {
  flex: 1;
  min-width: 0;
  line-height: 1.4;
  overflow-wrap: anywhere;
}

.p-toast__close {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: 50%;
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-toast__close:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-toast-enter-active {
  transition:
    opacity 260ms var(--ease-out),
    transform 380ms cubic-bezier(0.34, 1.4, 0.64, 1);
}

.p-toast-leave-active {
  position: absolute;
  transition:
    opacity 160ms var(--ease),
    transform 160ms var(--ease);
}

.p-toast-move {
  transition: transform 300ms var(--ease-out);
}

.p-toast-enter-from {
  opacity: 0;
  transform: translateY(16px) scale(0.94);
}

.p-toast-leave-to {
  opacity: 0;
  transform: scale(0.96);
}

@media (prefers-reduced-motion: reduce) {
  .p-toast-enter-from,
  .p-toast-leave-to {
    transform: none;
  }
}
</style>
