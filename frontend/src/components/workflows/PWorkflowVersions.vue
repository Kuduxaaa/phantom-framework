<script setup lang="ts">
/**
 * Version history of the open workflow: each saved definition with its
 * step count and triggers. Restoring makes an earlier version current
 * again as a new version, so nothing is lost; runs keep the version they
 * ran.
 */

import { onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { workflowsApi } from '@/api/resources'
import type { Workflow, WorkflowVersion } from '@/api/workflowTypes'
import { useUiStore } from '@/stores/ui'
import { useWorkflowsStore } from '@/stores/workflows'
import { fmtRel } from '@/utils/time'

const props = defineProps<{ workflow: Workflow }>()

const store = useWorkflowsStore()
const ui = useUiStore()

const versions = ref<WorkflowVersion[]>([])

async function load(): Promise<void> {
  versions.value = await workflowsApi.versions(props.workflow.vault_id, props.workflow.id).catch(() => [])
}

onMounted(load)
watch(() => props.workflow.version, () => void load())

async function restore(version: number): Promise<void> {
  try {
    const restored = await workflowsApi.restore(props.workflow.vault_id, props.workflow.id, version)

    store.upsert(restored)
    store.reset(restored)
    ui.notify(`Version ${version} restored as version ${restored.version}`)
  } catch (error) {
    ui.fail(error)
  }
}

function triggers(item: WorkflowVersion): string {
  return item.triggers.map((trigger) => (trigger.kind === 'schedule' ? `every ${trigger.every_minutes} min` : trigger.kind === 'event' ? `on ${trigger.event}` : 'manual')).join(', ')
}
</script>

<template>
  <ol class="p-wfv" aria-label="Versions">
    <li v-for="item in versions" :key="item.version">
      <strong>v{{ item.version }}</strong>
      <span>{{ item.steps.length }} step{{ item.steps.length === 1 ? '' : 's' }} · {{ triggers(item) }} · {{ fmtRel(new Date(item.created_at)) }}</span>
      <em v-if="item.version === workflow.version">current</em>
      <PButton v-else size="sm" variant="ghost" @click="restore(item.version)">Restore</PButton>
    </li>
  </ol>
</template>

<style scoped>
.p-wfv {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-wfv li {
  display: flex;
  align-items: center;
  gap: 10px;
  min-height: 32px;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-wfv strong {
  width: 32px;
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-wfv span {
  flex: 1;
}

.p-wfv em {
  font-size: 11px;
  font-style: normal;
  color: var(--fg);
}
</style>
