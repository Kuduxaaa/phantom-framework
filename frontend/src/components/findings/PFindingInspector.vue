<script setup lang="ts">
/**
 * The finding inspector: a resizable panel docked to the right of the
 * page it is opened from (Findings, Targets). It renders nothing while
 * no finding is inspected; Escape closes it. With `fill` it takes the
 * whole page instead. The finding itself is `PFindingDetail`; changes go
 * straight to the findings store, which saves them on the backend.
 */

import { onBeforeUnmount, onMounted } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PResizeHandle from '@/components/atoms/PResizeHandle.vue'
import { useFindingInspector } from '@/composables/useFindingInspector'
import { useResizable } from '@/composables/useResizable'
import PFindingDetail from './PFindingDetail.vue'

interface Props {
  fill?: boolean
}

withDefaults(defineProps<Props>(), {
  fill: false,
})

const panel = useResizable('finding-inspector', { initial: 540, min: 400, max: 900 })
const state = useFindingInspector()

function onKey(event: KeyboardEvent): void {
  const target = event.target as HTMLElement | null

  const inLayer = target?.closest('input, textarea, select, [role="menu"], [role="listbox"], [role="dialog"]')

  if (event.key === 'Escape' && state.finding.value && !event.defaultPrevented && !inLayer) {
    state.close()
  }
}

onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <Transition name="p-finding-panel">
    <aside
      v-if="state.finding.value"
      class="p-finding-panel"
      :class="{ 'is-dragging': panel.dragging.value, 'is-fill': fill }"
      :style="{ width: `${panel.width.value}px` }"
      aria-label="Finding"
    >
      <PResizeHandle v-if="!fill" :panel="panel" edge="start" label="Resize finding inspector" />

      <PFindingDetail :finding="state.finding.value" :state="state">
        <template #close>
          <PIconButton tooltip="Close" shortcut="esc" tooltip-position="left" @click="state.close">
            <PIcon name="close" :size="14" />
          </PIconButton>
        </template>
      </PFindingDetail>
    </aside>
  </Transition>
</template>

<style scoped>
.p-finding-panel {
  position: relative;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
  margin: 6px 0 0 6px;
  border-radius: var(--r-4);
  background: var(--surface);
  box-shadow:
    inset 0 0 0 1px var(--line),
    var(--shadow-2);
  transition: width 320ms var(--ease-out);
}

.p-finding-panel.is-fill {
  flex: 1 1 0;
  min-width: 0;
}

.p-finding-panel.is-dragging {
  transition: none;
}

.p-finding-panel-enter-active,
.p-finding-panel-leave-active {
  transition:
    transform var(--dur-slow) var(--ease-out),
    opacity var(--dur-slow) var(--ease-out),
    margin var(--dur-slow) var(--ease-out);
}

.p-finding-panel-enter-from,
.p-finding-panel-leave-to {
  opacity: 0;
  transform: translateX(16px);
  margin-right: -32px;
}

@media (max-width: 1179.98px) {
  .p-finding-panel {
    position: fixed;
    inset: 0 0 0 auto;
    z-index: 46;
    width: min(540px, 100vw) !important;
    margin: 0;
    border-radius: 0;
    box-shadow: -24px 0 80px var(--shade-6);
  }

  .p-finding-panel > .p-resize-handle {
    display: none;
  }
}
</style>
