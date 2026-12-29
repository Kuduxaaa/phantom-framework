<script setup lang="ts">
/**
 * A centred confirmation for report decisions (finalising, exporting
 * despite errors, deleting): a title, what happens, the blocking issues
 * when there are any (each jumps to where it is fixed), and the actions
 * in the `actions` slot. Escape or the overlay closes it and focus
 * returns to what opened it.
 */

import { toRef } from 'vue'
import { DialogContent, DialogDescription, DialogOverlay, DialogPortal, DialogRoot, DialogTitle } from 'reka-ui'
import type { ReportIssue } from '@/api/reportTypes'
import { useReturnFocus } from '@/composables/useReturnFocus'
import type { IssueTarget } from '@/utils/reports/validation'
import PReportIssueList from './PReportIssueList.vue'

interface Props {
  open:         boolean
  title:        string
  description?: string
  issues?:      ReportIssue[]
}

const props = withDefaults(defineProps<Props>(), {
  description: '',
  issues:      () => [],
})

const emit = defineEmits<{ 'update:open': [value: boolean]; go: [target: IssueTarget] }>()

const { restore } = useReturnFocus(toRef(props, 'open'))

function go(target: IssueTarget): void {
  emit('update:open', false)
  emit('go', target)
}
</script>

<template>
  <DialogRoot :open="open" @update:open="(value: boolean) => emit('update:open', value)">
    <DialogPortal>
      <DialogOverlay class="p-confirm__overlay" />

      <DialogContent class="p-confirm" @close-auto-focus="restore">
        <DialogTitle class="p-confirm__title">{{ title }}</DialogTitle>
        <DialogDescription v-if="description" class="p-confirm__description">{{ description }}</DialogDescription>

        <div v-if="issues.length" class="p-confirm__issues">
          <PReportIssueList :issues="issues" @go="go" />
        </div>

        <slot />

        <footer class="p-confirm__actions">
          <slot name="actions" />
        </footer>
      </DialogContent>
    </DialogPortal>
  </DialogRoot>
</template>

<style scoped>
.p-confirm__overlay {
  position: fixed;
  inset: 0;
  z-index: 90;
  background: var(--overlay);
  backdrop-filter: var(--overlay-blur);
}

.p-confirm {
  position: fixed;
  top: 18vh;
  left: 50%;
  z-index: 91;
  width: min(520px, calc(100vw - 48px));
  max-height: 70vh;
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 22px 22px 18px;
  border-radius: var(--r-4);
  background: var(--floating);
  box-shadow: var(--shadow-3);
  transform: translateX(-50%);
  outline: none;
  animation: p-confirm-in var(--dur-slow) var(--ease-out);
}

.p-confirm__title {
  margin: 0;
  font-family: var(--font-display);
  font-size: var(--t-xl);
  font-weight: 600;
  letter-spacing: -0.015em;
  color: var(--fg);
}

.p-confirm__description {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-confirm__issues {
  min-height: 0;
  overflow-y: auto;
  padding: 4px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-confirm__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  padding-top: 6px;
}

@keyframes p-confirm-in {
  from {
    opacity: 0;
    transform: translate(-50%, 6px) scale(0.985);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-confirm {
    animation-duration: 1ms;
  }
}
</style>
