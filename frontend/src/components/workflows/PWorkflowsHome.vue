<script setup lang="ts">
/**
 * The Workflows page: what a workflow is, in one breath, a field to
 * describe one for the agent to build, then yours with a switch each, then ready-made ones to start from. Each says when it
 * starts and what it does. A ready one is copied and opens turned off,
 * for you to look over and turn on; its tooltip says what it needs.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import PWorkflowDescribe from '@/components/workflows/PWorkflowDescribe.vue'
import type { Workflow, WorkflowTemplate, WorkflowTrigger } from '@/api/workflowTypes'
import { useWorkflowsStore } from '@/stores/workflows'
import { onMenuKey } from '@/utils/menuKey'
import { workflowMenu, type WorkflowAction } from '@/utils/menus/workflow'
import { stepSentence, triggerLabel } from '@/utils/workflowGraph'

const confirming = defineModel<number | null>('confirming', { required: true })

const emit = defineEmits<{ blank: []; described: []; use: [key: string]; act: [action: WorkflowAction, workflow: Workflow]; remove: [workflow: Workflow] }>()

const store = useWorkflowsStore()

const ready = computed<WorkflowTemplate[]>(() => store.templates.filter((item) => !item.steps.some((step) => step.kind.startsWith('program.'))))

function starts(triggers: WorkflowTrigger[]): string {
  return (triggers.length ? triggers : [{ kind: 'manual' } as WorkflowTrigger]).map(triggerLabel).join(', ')
}

/**
 * What a workflow does, its steps read one after another.
 */
function story(workflow: Workflow): string {
  if (workflow.problems.length) {
    return 'Needs fixing before it can run'
  }

  const steps = workflow.steps.map((step) => stepSentence(step, store.nodes[step.kind]?.title)).map((text) => (text.charAt(0).toLowerCase() + text.slice(1)))

  return `${starts(workflow.triggers)}: ${steps.join(', ')}`
}

function rowKey(event: KeyboardEvent, workflow: Workflow): void {
  if (event.key === 'Delete') {
    event.preventDefault()
    confirming.value = workflow.id
  } else {
    onMenuKey(event)
  }
}
</script>

<template>
  <div class="p-wfh">
    <header>
      <div>
        <h1>Workflows</h1>
        <PButton variant="secondary" size="md" @click="emit('blank')">Build it yourself</PButton>
      </div>
      <p>Small jobs Phantom does for you. Say what you need, and it goes through the steps by itself.</p>
    </header>

    <PWorkflowDescribe @sent="emit('described')" />

    <section v-if="store.items.length" aria-label="Your workflows">
      <ul>
        <li v-for="workflow in store.items" :key="workflow.id">
          <PRowConfirm v-if="confirming === workflow.id" :message="`Delete ${workflow.name} and its runs?`" :height="64" @keep="confirming = null" @confirm="emit('remove', workflow)" />

          <ContextMenu v-else :modal="false">
            <ContextMenuTrigger as-child>
              <div class="p-wfh__row">
                <button type="button" class="p-wfh__hit" @click="emit('act', 'open', workflow)" @keydown="rowKey($event, workflow)">
                  <strong>{{ workflow.name }}</strong>
                  <span :class="{ 'is-broken': workflow.problems.length }">{{ story(workflow) }}</span>
                </button>
                <PToggle :model-value="workflow.enabled" :aria-label="`${workflow.name} is on`" :disabled="Boolean(workflow.problems.length) && !workflow.enabled" @update:model-value="emit('act', 'toggle', workflow)" />
              </div>
            </ContextMenuTrigger>
            <PObjectMenu :items="workflowMenu(workflow)" :label="workflow.name" @pick="(action: WorkflowAction) => emit('act', action, workflow)" />
          </ContextMenu>
        </li>
      </ul>
    </section>

    <section aria-labelledby="p-wfh-ready">
      <h2 id="p-wfh-ready">Ready to use</h2>
      <ul>
        <li v-for="item in ready" :key="item.key">
          <button type="button" class="p-wfh__row p-wfh__ready" :title="item.requires.length ? `Needs: ${item.requires.join(', ')}` : undefined" @click="emit('use', item.key)">
            <span class="p-wfh__hit">
              <strong>{{ item.name }}</strong>
              <span>{{ item.description }}</span>
            </span>
            <PIcon name="arrow-right" :size="14" />
          </button>
        </li>
      </ul>
    </section>
  </div>
</template>

<style scoped>
.p-wfh {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: var(--page-top) 40px 80px;
}

.p-wfh > * {
  max-width: var(--page-text);
  margin-inline: auto;
}

.p-wfh header > div {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  min-height: 36px;
}

.p-wfh h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
}

.p-wfh header p {
  max-width: 560px;
  margin: 10px 0 0;
  font-size: var(--t-lg);
  line-height: 1.65;
  color: var(--fg-subtle);
}

.p-wfh section {
  margin-top: 40px;
}

.p-wfh section + section {
  margin-top: 48px;
}

.p-wfh h2 {
  margin: 0 0 8px;
  font-size: var(--t-md);
  font-weight: 500;
}

.p-wfh ul {
  display: flex;
  flex-direction: column;
  margin: 0 -14px;
  padding: 0;
  list-style: none;
}

.p-wfh__row {
  position: relative;
  display: flex;
  align-items: center;
  gap: 20px;
  width: 100%;
  padding: 12px 14px;
  border-radius: var(--r-3);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-wfh__row:hover {
  background: var(--hover);
}

.p-wfh__hit {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
  text-align: left;
}

button.p-wfh__hit::after {
  content: '';
  position: absolute;
  inset: 0;
  border-radius: inherit;
}

.p-wfh__row > :deep(.p-toggle) {
  position: relative;
  z-index: 1;
}

.p-wfh__hit strong {
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-wfh__hit > span {
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-wfh__hit > .is-broken {
  color: var(--err);
}

.p-wfh__ready :deep(svg) {
  flex-shrink: 0;
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease);
}

.p-wfh__ready:hover :deep(svg),
.p-wfh__ready:focus-visible :deep(svg) {
  opacity: 1;
}

.p-wfh__hit:focus-visible,
.p-wfh__ready:focus-visible {
  outline: none;
}

.p-wfh__row:has(.p-wfh__hit:focus-visible),
.p-wfh__ready:focus-visible {
  box-shadow: inset 0 0 0 1px var(--focus);
}

@media (max-width: 639.98px) {
  .p-wfh {
    padding: 24px 16px 48px;
  }

  .p-wfh ul {
    margin: 0 -10px;
  }

  .p-wfh__row {
    padding: 10px;
  }
}
</style>
