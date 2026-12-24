<script setup lang="ts">
/**
 * Access: what each connection may do, in one place. Pick a model
 * provider or a Bridge connection on the left (only when there is more
 * than one); on the right its preset,
 * the resource × action matrix and, for a provider, what runs without
 * asking. Below, the rules no grant can override, as the backend lists
 * them. Access is global: every connection works across all workspaces.
 * Each connection in the list has the same right-click actions as its
 * row in Connections.
 */

import { computed, ref, watch } from 'vue'
import { t } from '@/i18n'
import { useConnectionsStore } from '@/stores/connections'
import { useProvidersStore } from '@/stores/providers'
import { connectionRows } from '@/utils/connections/unified'
import PAiAccessEditor from './PAiAccessEditor.vue'
import PAiAccessItem from './PAiAccessItem.vue'
import PAiRules from './PAiRules.vue'
import './ai.css'

const connections = useConnectionsStore()
const providers = useProvidersStore()

const rows = computed(() => connectionRows(providers.items, connections.tokens, connections.agents, connections.model?.presets ?? []).filter((row) => !row.token || row.token.status === 'active'))
const selected = ref<string>('')
const current = computed(() => rows.value.find((row) => row.key === selected.value) ?? null)
const entries: Record<string, InstanceType<typeof PAiAccessItem> | null> = {}

watch(rows, (list) => {
  if (!list.some((row) => row.key === selected.value)) {
    selected.value = list[0]?.key ?? ''
  }
}, { immediate: true })

/**
 * Move the selection with the arrow keys.
 */
function move(step: number): void {
  const index = rows.value.findIndex((row) => row.key === selected.value)
  const next = rows.value[(index + step + rows.value.length) % rows.value.length]

  if (next) {
    selected.value = next.key
    entries[next.key]?.focus()
  }
}
</script>

<template>
  <div class="p-ai-section">
    <div v-if="rows.length" class="p-ai-access" :class="{ 'is-single': rows.length === 1 }">
      <div v-if="rows.length > 1" class="p-ai-access__list" role="listbox" :aria-label="t('ai.access.list')" @keydown.down.prevent="move(1)" @keydown.up.prevent="move(-1)">
        <PAiAccessItem
          v-for="row in rows"
          :key="row.key"
          :ref="(item) => (entries[row.key] = item as InstanceType<typeof PAiAccessItem> | null)"
          :row="row"
          :selected="row.key === selected"
          @select="selected = row.key"
        />
      </div>

      <PAiAccessEditor v-if="current && connections.model" :key="current.key" :row="current" :model="connections.model" />
    </div>

    <p v-else class="p-conn-empty">{{ t('ai.access.empty') }}</p>

    <PAiRules />
  </div>
</template>
