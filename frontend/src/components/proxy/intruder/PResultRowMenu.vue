<script setup lang="ts">
/**
 * Right-click menu of a result: open in Repeater, compare with the base
 * request, save to history, add its payloads to a collection, record a
 * finding.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  ContextMenu, ContextMenuContent, ContextMenuItem, ContextMenuSeparator, ContextMenuSub, ContextMenuSubContent,
  ContextMenuSubTrigger, ContextMenuTrigger,
} from '@/components/ui/context-menu'
import type { AttackResult } from '@/api/intruderTypes'
import type { PayloadCollection } from '@/api/payloadTypes'
import { payloadsApi } from '@/api/resources'
import type { ResultActions } from '@/composables/useResultActions'
import { useIntruderStore } from '@/stores/intruder'

interface Props {
  row:     AttackResult | null
  actions: ResultActions
}

const props = defineProps<Props>()

const intruder = useIntruderStore()

const collections = ref<PayloadCollection[]>([])

async function loadCollections(open: boolean): Promise<void> {
  if (open) {
    collections.value = (await payloadsApi.collections({}).catch(() => [])).slice(0, 12)
  }
}

function values(): string[] {
  return [...new Set((props.row?.payloads ?? []).map((payload) => payload.value))]
}
</script>

<template>
  <ContextMenu :modal="false" @update:open="loadCollections">
    <ContextMenuTrigger as-child>
      <slot />
    </ContextMenuTrigger>

    <ContextMenuContent v-if="row" class="w-60">
      <ContextMenuItem @select="actions.repeat(row.index)"><PIcon name="arrow-right" :size="14" /> Open in Repeater</ContextMenuItem>
      <ContextMenuItem @select="actions.compare(row.index)"><PIcon name="layers" :size="14" /> Compare with the base request</ContextMenuItem>
      <ContextMenuItem @select="actions.save(row.index)"><PIcon name="download" :size="14" /> Save to history</ContextMenuItem>

      <ContextMenuSeparator class="bg-hair" />

      <ContextMenuSub>
        <ContextMenuSubTrigger><PIcon name="payload" :size="14" /> Add payloads to</ContextMenuSubTrigger>
        <ContextMenuSubContent class="w-56">
          <ContextMenuItem v-for="collection in collections" :key="collection.id" @select="actions.addPayloads(row.index, collection.id, values())">
            {{ collection.name }}
          </ContextMenuItem>
          <ContextMenuItem v-if="!collections.length" disabled>No collections yet</ContextMenuItem>
        </ContextMenuSubContent>
      </ContextMenuSub>

      <ContextMenuItem @select="actions.recordFinding(row.index)"><PIcon name="bug" :size="14" /> Record a finding</ContextMenuItem>
    </ContextMenuContent>
  </ContextMenu>
</template>
