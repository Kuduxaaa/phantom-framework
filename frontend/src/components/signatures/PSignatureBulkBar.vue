<script setup lang="ts">
/**
 * One quiet line above the signatures: how many there are and Select
 * all, or, while some are selected, how many and what can be done with
 * them. Deleting asks in place.
 */

import { ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import type { SignatureBulkAction } from '@/api/types'

interface Props {
  total:     number
  count:     number
  deletable: boolean
  busy:      boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ all: []; clear: []; act: [action: SignatureBulkAction] }>()

const confirming = ref<boolean>(false)

watch(() => props.count, () => { confirming.value = false })
</script>

<template>
  <PRowConfirm v-if="confirming" :message="`Delete ${count.toLocaleString()}?`" :busy="busy" :height="28" @keep="confirming = false" @confirm="emit('act', 'delete')" />

  <div v-else class="p-sig-bar" role="toolbar" aria-label="Signature actions">
    <template v-if="count">
      <span>{{ count.toLocaleString() }} selected</span>
      <PIconButton tooltip="Turn on" :disabled="busy" @click="emit('act', 'on')"><PIcon name="play" :size="12" /></PIconButton>
      <PIconButton tooltip="Turn off" :disabled="busy" @click="emit('act', 'off')"><PIcon name="pause" :size="12" /></PIconButton>
      <PIconButton v-if="deletable" tooltip="Delete" :disabled="busy" @click="confirming = true"><PIcon name="trash" :size="12" /></PIconButton>
      <PIconButton tooltip="Clear selection" :disabled="busy" @click="emit('clear')"><PIcon name="close" :size="12" /></PIconButton>
    </template>

    <template v-else>
      <span>{{ total.toLocaleString() }} {{ total === 1 ? 'signature' : 'signatures' }}</span>
      <button v-if="total" type="button" class="p-sig-bar__all" @click="emit('all')">Select all</button>
    </template>
  </div>
</template>

<style scoped>
.p-sig-bar {
  display: flex;
  align-items: center;
  flex-shrink: 0;
  height: 28px;
  padding: 0 2px 0 8px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sig-bar > span {
  flex: 1;
  min-width: 0;
  white-space: nowrap;
  font-variant-numeric: tabular-nums;
}

.p-sig-bar__all {
  padding: 4px 6px;
  color: var(--fg-muted);
}

.p-sig-bar__all:hover {
  color: var(--fg);
}
</style>
