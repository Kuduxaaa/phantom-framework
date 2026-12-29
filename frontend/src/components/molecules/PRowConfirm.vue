<script setup lang="ts">
/**
 * The in-place confirmation a row turns into before a destructive
 * action: what will happen, Keep and the action. Keep takes focus when
 * it appears, so Enter keeps and Tab reaches the action; Escape keeps.
 * The full message shows on hover when the row cuts it.
 */

import { onMounted, ref } from 'vue'
import { t } from '@/i18n'

interface Props {
  message: string
  action?: string
  busy?:   boolean
  height?: number
}

withDefaults(defineProps<Props>(), {
  action: () => t('common.actions.delete'),
  busy:   false,
  height: 32,
})

const emit = defineEmits<{
  keep:    []
  confirm: []
}>()

const keep = ref<HTMLButtonElement | null>(null)

onMounted(() => keep.value?.focus())
</script>

<template>
  <div class="p-row-confirm" role="group" :aria-label="message" :style="{ minHeight: `${height}px` }" @keydown.esc.stop.prevent="emit('keep')" @click.stop>
    <span :title="message">{{ message }}</span>
    <button ref="keep" type="button" :disabled="busy" @click="emit('keep')">{{ t('shell.confirm.keep') }}</button>
    <button type="button" class="is-danger" :disabled="busy" @click="emit('confirm')">{{ action }}</button>
  </div>
</template>

<style scoped>
.p-row-confirm {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  padding: 0 4px 0 10px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  animation: p-row-confirm-in var(--dur) var(--ease-out);
}

.p-row-confirm span {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-row-confirm button {
  flex-shrink: 0;
  height: 24px;
  padding: 0 9px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-row-confirm button:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-row-confirm button:focus-visible {
  outline: none;
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-row-confirm .is-danger,
.p-row-confirm .is-danger:hover:not(:disabled) {
  color: var(--err);
}

@keyframes p-row-confirm-in {
  from {
    opacity: 0;
  }
}
</style>
