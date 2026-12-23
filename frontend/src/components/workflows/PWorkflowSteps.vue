<script setup lang="ts">
/**
 * The steps of a workflow, top to bottom in the order they run. A step
 * says in one line what it does; clicking it opens its settings in
 * place. Steps move by dragging or with Alt and the arrow keys, + on the
 * line between two steps adds one there, and Delete removes the focused
 * step. Steps connect themselves (`utils/workflowGraph.ts`). After a run
 * the number becomes how the step went.
 */

import { computed, nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { DropdownMenu, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import type { StepState, WorkflowProblem, WorkflowStep } from '@/api/workflowTypes'
import { stepMenu, type StepAction } from '@/utils/menus/workflow'
import { insertStep, moveStep, problemsOf, stepSentence, withoutStep, type Nodes } from '@/utils/workflowGraph'
import PWorkflowAddStep from './PWorkflowAddStep.vue'
import PWorkflowInspector from './PWorkflowInspector.vue'

interface Props {
  steps:    WorkflowStep[]
  nodes:    Nodes
  problems: WorkflowProblem[]
  states?:  Record<string, StepState>
}

const props = withDefaults(defineProps<Props>(), {
  states: undefined,
})

const emit = defineEmits<{ 'update:steps': [steps: WorkflowStep[]] }>()

const opened = defineModel<string | null>('open', { required: true })

const DRAG = 'application/x-phantom-step'

const list = ref<HTMLElement | null>(null)
const dragged = ref<string | null>(null)
const target = ref<number | null>(null)

const rows = computed(() => props.steps.map((step) => ({
  step,
  spec:    props.nodes[step.kind],
  text:    stepSentence(step, props.nodes[step.kind]?.title),
  problem: problemsOf(props.problems, step.id)[0]?.message,
  status:  props.states?.[step.id]?.status,
})))

const kinds = computed(() => Object.values(props.nodes).filter((node) => !node.kind.startsWith('program.')))

function toggle(id: string): void {
  opened.value = opened.value === id ? null : id
}

function add(kind: string, at: number): void {
  const made = insertStep(props.steps, props.nodes, kind, at)

  emit('update:steps', made.steps)
  opened.value = made.id
}

function remove(id: string): void {
  emit('update:steps', withoutStep(props.steps, props.nodes, id))

  if (opened.value === id) {
    opened.value = null
  }
}

async function move(id: string, to: number): Promise<void> {
  emit('update:steps', moveStep(props.steps, props.nodes, id, to))
  await nextTick()
  list.value?.querySelector<HTMLElement>(`[data-step="${id}"]`)?.focus()
}

function act(action: StepAction, id: string, index: number): void {
  if (action === 'configure') {
    opened.value = id
  } else if (action === 'delete') {
    remove(id)
  } else {
    void move(id, index + (action === 'up' ? -1 : 1))
  }
}

function onKey(event: KeyboardEvent, id: string, index: number): void {
  if (event.altKey && (event.key === 'ArrowUp' || event.key === 'ArrowDown')) {
    event.preventDefault()
    void move(id, index + (event.key === 'ArrowUp' ? -1 : 1))
  } else if (event.key === 'Delete') {
    event.preventDefault()
    remove(id)
  }
}

function onDragStart(event: DragEvent, id: string): void {
  dragged.value = id
  event.dataTransfer?.setData(DRAG, id)

  if (event.dataTransfer) {
    event.dataTransfer.effectAllowed = 'move'
  }
}

function onDrop(index: number): void {
  if (dragged.value !== null) {
    void move(dragged.value, index)
  }

  onDragEnd()
}

function onDragEnd(): void {
  dragged.value = null
  target.value = null
}

function mark(status: StepState['status'] | undefined): string {
  return { succeeded: 'Done', approved: 'Approved', failed: 'Failed', awaiting_approval: 'Waits for you' }[status ?? 'succeeded']
}
</script>

<template>
  <div class="p-wfs">
    <ol ref="list" class="p-wfs__list" aria-label="Steps">
      <li
        v-for="(row, index) in rows"
        :key="row.step.id"
        class="p-wfs__item"
        :class="{ 'is-open': opened === row.step.id, 'is-dragged': dragged === row.step.id, 'is-target': target === index && dragged !== row.step.id }"
        @dragover.prevent="dragged && (target = index)"
        @drop.prevent="onDrop(index)"
      >
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-wfs__row">
              <button
                type="button"
                class="p-wfs__hit"
                draggable="true"
                :data-step="row.step.id"
                :aria-expanded="opened === row.step.id"
                @click="toggle(row.step.id)"
                @keydown="onKey($event, row.step.id, index)"
                @dragstart="onDragStart($event, row.step.id)"
                @dragend="onDragEnd"
              >
                <span class="p-wfs__mark" :class="row.status && `is-${row.status}`" :title="row.status && mark(row.status)">
                  <PIcon v-if="row.status === 'succeeded' || row.status === 'approved'" name="check" :size="12" :aria-label="mark(row.status)" />
                  <PIcon v-else-if="row.status === 'failed'" name="close" :size="11" :aria-label="mark(row.status)" />
                  <template v-else>{{ index + 1 }}</template>
                </span>

                <span class="p-wfs__text">
                  <strong>{{ row.text }}</strong>
                  <span v-if="row.problem" class="is-problem">{{ row.problem }}</span>
                  <span v-else-if="opened === row.step.id">{{ row.spec?.description }}</span>
                </span>

                <small v-if="row.spec?.risk === 'approval'">Asks you first</small>
              </button>

              <DropdownMenu>
                <DropdownMenuTrigger as-child>
                  <button type="button" class="p-wfs__more" :aria-label="`Actions for step ${index + 1}`" title="More"><PIcon name="more" :size="15" /></button>
                </DropdownMenuTrigger>
                <PObjectMenu variant="dropdown" :items="stepMenu(index, rows.length)" :label="row.spec?.title ?? row.step.kind" @pick="(action: StepAction) => act(action, row.step.id, index)" />
              </DropdownMenu>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="stepMenu(index, rows.length)" :label="row.spec?.title ?? row.step.kind" @pick="(action: StepAction) => act(action, row.step.id, index)" />
        </ContextMenu>

        <PWorkflowInspector v-if="opened === row.step.id" class="p-wfs__settings" :step="row.step" :spec="row.spec" :steps="steps" :nodes="nodes" @update:steps="(next) => emit('update:steps', next)" />

        <PWorkflowAddStep v-if="index < rows.length - 1" :nodes="kinds" @add="(kind) => add(kind, index + 1)">
          <button type="button" class="p-wfs__between" :aria-label="`Add a step after step ${index + 1}`" title="Add a step here"><PIcon name="plus" :size="11" /></button>
        </PWorkflowAddStep>
      </li>
    </ol>

    <PWorkflowAddStep :nodes="kinds" @add="(kind) => add(kind, steps.length)">
      <button type="button" class="p-wfs__add">
        <span><PIcon name="plus" :size="13" /></span>
        Add a step
      </button>
    </PWorkflowAddStep>
  </div>
</template>

<style scoped src="./workflow-steps.css"></style>
