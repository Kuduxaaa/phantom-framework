<script setup lang="ts">
/**
 * What starts the workflow, as a sentence: you, a schedule (every 15
 * minutes to a week) or an event in the workspace. One menu holds every
 * choice; picking one adds or removes it, since a workflow may start in
 * more than one way. A schedule or an event starts one run per slot or
 * per event; steps that need you are refused in such runs, and the
 * definition check says so. With no choice left it starts when you run it.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { DropdownMenu, DropdownMenuCheckboxItem, DropdownMenuContent, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { WorkflowTrigger } from '@/api/workflowTypes'
import { triggerLabel } from '@/utils/workflowGraph'

const props = defineProps<{ triggers: WorkflowTrigger[]; events: string[] }>()

const emit = defineEmits<{ 'update:triggers': [triggers: WorkflowTrigger[]] }>()

const EVERY = [15, 60, 360, 720, 1440, 10080]

const groups = computed<WorkflowTrigger[][]>(() => [
  [{ kind: 'manual' }],
  EVERY.map((minutes) => ({ kind: 'schedule', every_minutes: minutes })),
  props.events.map((event) => ({ kind: 'event', event })),
])

const sentence = computed<string>(() => {
  const labels = (props.triggers.length ? props.triggers : [{ kind: 'manual' } as WorkflowTrigger]).map(triggerLabel)

  return labels.map((label, index) => (index ? label.charAt(0).toLowerCase() + label.slice(1) : label)).join(', or ')
})

function same(a: WorkflowTrigger, b: WorkflowTrigger): boolean {
  return a.kind === b.kind && a.every_minutes === b.every_minutes && a.event === b.event
}

function isOn(trigger: WorkflowTrigger): boolean {
  return props.triggers.some((item) => same(item, trigger))
}

/**
 * One schedule at a time; events and the schedule combine freely.
 */
function toggle(trigger: WorkflowTrigger): void {
  if (trigger.kind === 'manual') {
    emit('update:triggers', [trigger])

    return
  }

  const rest = props.triggers.filter((item) => item.kind !== 'manual' && !same(item, trigger) && !(trigger.kind === 'schedule' && item.kind === 'schedule'))
  const next = isOn(trigger) ? rest : [...rest, trigger]

  emit('update:triggers', next.length ? next : [{ kind: 'manual' }])
}
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-wftr" :aria-label="`Starts: ${sentence}`" title="What starts it">
        <PIcon name="clock" :size="14" />
        {{ sentence }}
        <PIcon name="chevron-down" :size="12" />
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="start" :side-offset="6" class="w-64">
      <template v-for="(group, index) in groups" :key="index">
        <DropdownMenuSeparator v-if="index && group.length" class="bg-hair" />
        <DropdownMenuCheckboxItem v-for="trigger in group" :key="triggerLabel(trigger)" :model-value="isOn(trigger)" @select.prevent="toggle(trigger)">
          {{ triggerLabel(trigger) }}
        </DropdownMenuCheckboxItem>
      </template>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-wftr {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  width: fit-content;
  max-width: 100%;
  margin-left: -8px;
  padding: 5px 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  text-align: left;
  color: var(--fg-muted);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-wftr svg {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-wftr:hover,
.p-wftr[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-wftr:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
</style>
