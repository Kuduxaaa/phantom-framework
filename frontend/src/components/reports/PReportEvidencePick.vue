<script setup lang="ts">
/**
 * The requests of one chosen finding, to pick as its evidence in a new
 * report. Loaded when opened; every linked request starts picked, and
 * unpicking one leaves it out of the report. With automatic evidence
 * on, requests that notes about the finding name are added as well.
 */

import { onMounted, ref } from 'vue'
import { findingsApi } from '@/api/resources'
import type { FindingRequestItem } from '@/api/types'
import { useWorkspaceStore } from '@/stores/workspace'

const props = defineProps<{ findingId: number; picked: Set<number> | undefined }>()

const emit = defineEmits<{ change: [flowIds: Set<number>] }>()

const workspace = useWorkspaceStore()

const requests = ref<FindingRequestItem[] | null>(null)

onMounted(async () => {
  requests.value = !workspace.ready ? [] : await findingsApi.requests(props.findingId).catch(() => [])

  if (!props.picked) emit('change', new Set(requests.value.map((item) => item.flow_id)))
})

function toggle(flowId: number): void {
  const next = new Set(props.picked ?? [])

  if (!next.delete(flowId)) next.add(flowId)

  emit('change', next)
}
</script>

<template>
  <div class="p-evidence-pick">
    <p v-if="requests === null" class="p-evidence-pick__empty">Loading requests…</p>
    <p v-else-if="!requests.length" class="p-evidence-pick__empty">No requests are linked to this finding. Link them from Proxy history or the finding's Evidence tab.</p>
    <label v-for="item in requests ?? []" :key="item.flow_id" class="p-evidence-pick__row">
      <input type="checkbox" :checked="picked?.has(item.flow_id) ?? true" @change="toggle(item.flow_id)" />
      <code>{{ item.method }}</code>
      <span class="p-evidence-pick__url">{{ item.url }}</span>
      <span class="p-evidence-pick__status">{{ item.status_code ?? '—' }}</span>
    </label>
  </div>
</template>

<style scoped>
.p-evidence-pick {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 4px 0 6px 28px;
  padding: 6px 8px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
}

.p-evidence-pick__empty {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-evidence-pick__row {
  display: grid;
  grid-template-columns: auto auto 1fr auto;
  align-items: center;
  gap: 8px;
  font-size: var(--t-sm);
  color: var(--fg-muted);
  cursor: pointer;
}

.p-evidence-pick__row input {
  accent-color: var(--fg);
}

.p-evidence-pick__row code {
  font-size: var(--t-xs);
  color: var(--fg);
}

.p-evidence-pick__url {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-evidence-pick__status {
  font: var(--t-xs) var(--font-mono);
  color: var(--fg-faint);
}
</style>
