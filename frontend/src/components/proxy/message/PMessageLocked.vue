<script setup lang="ts">
/**
 * Locked state of the message editor while it holds hidden secrets.
 *
 * Shows the masked message read-only with a bar explaining why, so a
 * placeholder can never be sent by mistake. Revealing is emitted; the
 * viewer then turns back into the editor.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import PMessageCode from './PMessageCode.vue'
import type { CodeLinesState } from '@/composables/useCodeLines'

interface Props {
  secrets: number
  code:    CodeLinesState
  wrap:    boolean
  numbers: boolean
}

defineProps<Props>()

const emit = defineEmits<{ reveal: [] }>()
</script>

<template>
  <div class="p-message__locked">
    <div class="p-message__lockbar">
      <PIcon name="lock" :size="13" />
      {{ secrets }} {{ secrets === 1 ? 'secret is' : 'secrets are' }} hidden. Reveal them to edit; they stay shown until you hide them.
      <button type="button" @click="emit('reveal')">Reveal and edit</button>
    </div>

    <PMessageCode :code="code" :wrap="wrap" :numbers="numbers" />
  </div>
</template>

<style scoped>
.p-message__locked {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-message__lockbar {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: 10px 12px 0;
  padding: 8px 8px 8px 12px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-message__lockbar button {
  margin-left: auto;
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--surface-3);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
}
</style>
