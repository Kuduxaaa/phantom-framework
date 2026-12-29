<script setup lang="ts">
/**
 * Runs of the open workflow, newest first, and the chosen run's log.
 * A run waiting on a step offers Approve; a failed or cancelled one
 * offers Resume, which continues from its first unfinished step; a live
 * one offers Cancel. Every run has the same actions on right click.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { workflowsApi } from '@/api/resources'
import type { WorkflowRun } from '@/api/workflowTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { useWorkflowsStore } from '@/stores/workflows'
import { onMenuKey } from '@/utils/menuKey'
import { runMenu, type RunAction } from '@/utils/menus/workflow'
import { fmtRel } from '@/utils/time'

const emit = defineEmits<{ focus: [run: WorkflowRun | null] }>()

const LABEL: Record<WorkflowRun['status'], string> = {
  queued: 'Queued', running: 'Running', awaiting_approval: 'Waits for you', succeeded: 'Done', failed: 'Failed', cancelled: 'Cancelled',
}

const store = useWorkflowsStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const chosenId = ref<number | null>(null)
const chosen = computed<WorkflowRun | undefined>(() => store.runs.find((run) => run.id === chosenId.value) ?? store.runs[0])

watch(chosen, (run) => emit('focus', run ?? null), { immediate: true })

async function act(action: RunAction, run: WorkflowRun): Promise<void> {
  if (!workspace.ready) {
    return
  }

  try {
    const call = { approve: workflowsApi.approve, cancel: workflowsApi.cancel, resume: workflowsApi.resume }[action]

    store.upsertRun(await call(run.id))
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <section class="p-wfr" aria-label="Runs">
    <ul v-if="store.runs.length" class="p-wfr__list">
      <li v-for="run in store.runs" :key="run.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <button type="button" class="p-wfr__row" :aria-expanded="chosen?.id === run.id" :title="`Run ${run.id}, version ${run.version}`" :data-status="run.status" @click="chosenId = run.id" @keydown="onMenuKey">
              <span class="p-wfr__dot" aria-hidden="true" />
              <strong>{{ LABEL[run.status] }}</strong>
              <small v-if="run.dry_run">Only tried</small>
              <small v-else-if="run.trigger !== 'manual'">{{ run.trigger === 'schedule' ? 'On schedule' : 'After an event' }}</small>
              <time>{{ fmtRel(new Date(run.created_at)) }}</time>
            </button>
          </ContextMenuTrigger>
          <PObjectMenu :items="runMenu(run)" :label="`Run #${run.id}`" @pick="(action: RunAction) => act(action, run)" />
        </ContextMenu>
      </li>
    </ul>
    <p v-else class="p-wfr__empty">It has not run yet. Try it to see what it would do; nothing is changed.</p>

    <div v-if="chosen" class="p-wfr__detail">
      <div class="p-wfr__actions">
        <PButton v-if="chosen.status === 'awaiting_approval'" size="sm" variant="accent" @click="act('approve', chosen)">Approve the waiting step</PButton>
        <PButton v-if="['failed', 'cancelled'].includes(chosen.status)" size="sm" @click="act('resume', chosen)">Resume</PButton>
        <PButton v-if="['queued', 'running', 'awaiting_approval'].includes(chosen.status)" size="sm" variant="ghost" @click="act('cancel', chosen)">Cancel</PButton>
        <span v-if="chosen.error" class="p-wfr__error">{{ chosen.error }}</span>
      </div>

      <ol class="p-wfr__log" aria-label="Run log">
        <li v-for="(entry, index) in chosen.log" :key="index" :data-level="entry.level">
          <time>{{ new Date(entry.at).toLocaleTimeString() }}</time>
          <span :title="entry.step ?? undefined">{{ entry.message }}</span>
        </li>
      </ol>
    </div>
  </section>
</template>

<style scoped>
.p-wfr__list {
  display: flex;
  flex-direction: column;
  gap: 1px;
  max-height: 260px;
  margin: 0 -12px;
  padding: 0;
  overflow: auto;
  list-style: none;
}

.p-wfr__row {
  display: flex;
  align-items: baseline;
  gap: 10px;
  width: 100%;
  padding: 8px 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  text-align: left;
}

.p-wfr__row:hover {
  background: var(--hover);
}

.p-wfr__row[aria-expanded='true'] {
  background: var(--active);
}

.p-wfr__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-wfr__row strong {
  font-weight: 400;
  color: var(--fg);
}

.p-wfr__row small,
.p-wfr__row time {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-wfr__row time {
  margin-left: auto;
}

.p-wfr__dot {
  align-self: center;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--fg-faint);
}

[data-status='succeeded'] .p-wfr__dot {
  background: var(--ok);
}

[data-status='failed'] .p-wfr__dot {
  background: var(--err);
}

[data-status='awaiting_approval'] .p-wfr__dot,
[data-status='running'] .p-wfr__dot {
  background: var(--fg);
}

.p-wfr__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-wfr__detail {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
  margin-top: 12px;
}

.p-wfr__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-wfr__actions:empty {
  display: none;
}

.p-wfr__error {
  font-size: var(--t-base);
  color: var(--err);
}

.p-wfr__log {
  max-height: 220px;
  margin: 0;
  padding: 0;
  overflow: auto;
  font-size: var(--t-base);
  list-style: none;
}

.p-wfr__log li {
  display: grid;
  grid-template-columns: 84px minmax(0, 1fr);
  gap: 12px;
  line-height: 1.8;
  color: var(--fg-muted);
}

.p-wfr__log time {
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-wfr__log [data-level='error'] span {
  color: var(--err);
}
</style>
