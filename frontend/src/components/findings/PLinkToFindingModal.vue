<script setup lang="ts">
/**
 * Link requests of the HTTP history to a finding as its evidence: search
 * the vault's findings, add an optional note (what the request shows),
 * pick one. Every chosen request is linked; linking a request again only
 * updates its note. Opened from the history row menu.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { watchDebounced } from '@vueuse/core'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { toFinding } from '@/api/adapters'
import { findingsApi } from '@/api/resources'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import type { Finding } from '@/types'

interface Props {
  open:    boolean
  flowIds: number[]
  label?:  string
}

const props = withDefaults(defineProps<Props>(), { label: '' })

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const ui = useUiStore()
const vaults = useVaultsStore()

const query = ref<string>('')
const note = ref<string>('')
const found = ref<Finding[]>([])
const busy = ref<boolean>(false)
const field = ref<HTMLInputElement | null>(null)

const title = computed<string>(() => (props.flowIds.length === 1 ? 'Link request to a finding' : `Link ${props.flowIds.length} requests to a finding`))

async function search(): Promise<void> {
  const vaultId = vaults.activeId

  found.value = vaultId === null ? [] : (await findingsApi.list(vaultId, { search: query.value.trim() || undefined }).catch(() => [])).slice(0, 30).map(toFinding)
}

watchDebounced(query, () => void search(), { debounce: 200 })

onMounted(async () => {
  await search()
  await nextTick()
  field.value?.focus()
})

watch(() => props.open, (open) => open && void search())

async function link(finding: Finding): Promise<void> {
  const vaultId = vaults.activeId

  if (vaultId === null || busy.value) return

  busy.value = true

  try {
    for (const flowId of props.flowIds) {
      await findingsApi.linkRequest(vaultId, finding.id, flowId, note.value.trim() || null)
    }

    ui.notify(`${props.flowIds.length === 1 ? 'Request' : `${props.flowIds.length} requests`} linked to #${finding.id} ${finding.title}`)
    emit('update:open', false)
  } catch (failure) {
    ui.fail(failure)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PComposer :open="open" :title="title" :description="label || 'The finding keeps these requests as evidence; Report Studio uses them first.'" @update:open="(value) => emit('update:open', value)">
    <div class="p-link-finding">
      <input ref="field" v-model="query" type="search" placeholder="Search findings by title or URL" aria-label="Search findings" />
      <input v-model="note" type="text" maxlength="200" placeholder="Note (optional): what this request shows" aria-label="Note" />

      <p v-if="!found.length" class="p-link-finding__empty">No findings match. Create one from the request instead.</p>

      <ul class="p-link-finding__list" aria-label="Findings">
        <li v-for="finding in found" :key="finding.id">
          <button type="button" :disabled="busy" @click="link(finding)">
            <PSeverityBadge :level="finding.severity" />
            <span class="p-link-finding__title">#{{ finding.id }} · {{ finding.title }}</span>
            <span class="p-link-finding__status">{{ finding.status.toLowerCase().replace(/_/g, ' ') }}</span>
          </button>
        </li>
      </ul>
    </div>
  </PComposer>
</template>

<style scoped>
.p-link-finding {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-link-finding input {
  height: 32px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--bg-sunken);
  font: inherit;
  font-size: 13px;
  color: var(--fg);
}

.p-link-finding input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-link-finding__empty {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-link-finding__list {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-link-finding__list button {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
  padding: 8px;
  border: 0;
  border-radius: var(--r-2);
  background: transparent;
  font: inherit;
  text-align: left;
  color: var(--fg);
  cursor: pointer;
}

.p-link-finding__list button:hover:not(:disabled),
.p-link-finding__list button:focus-visible {
  background: var(--hover);
}

.p-link-finding__title {
  flex: 1;
  min-width: 0;
  font-size: 13px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-link-finding__status {
  flex-shrink: 0;
  font-size: 11.5px;
  color: var(--fg-muted);
}
</style>
