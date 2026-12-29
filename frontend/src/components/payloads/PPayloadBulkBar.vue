<script setup lang="ts">
/**
 * Floating bar for the selected payloads: delete them, or clean them up
 * (trim whitespace, drop empty values, remove duplicates). It rises from
 * the bottom while something is selected.
 */

import PIcon from '@/components/atoms/PIcon.vue'

interface Props {
  count:    number
  readonly: boolean
}

defineProps<Props>()

const emit = defineEmits<{
  delete:    []
  normalize: [options: { trim?: boolean; drop_empty?: boolean; dedupe?: boolean }]
  clear:     []
}>()
</script>

<template>
  <Transition name="p-paybulk">
    <div v-if="count" class="p-paybulk" role="toolbar" aria-label="Selected payloads">
      <span class="p-paybulk__count"><b>{{ count.toLocaleString() }}</b> selected</span>

      <template v-if="!readonly">
        <button type="button" title="Remove spaces around each value" @click="emit('normalize', { trim: true })">Trim</button>
        <button type="button" title="Remove empty values" @click="emit('normalize', { drop_empty: true })">Drop empty</button>
        <button type="button" title="Keep the first of each duplicate" @click="emit('normalize', { dedupe: true })">Dedupe</button>
        <span class="p-paybulk__sep" />
        <button type="button" class="is-danger" @click="emit('delete')">
          <PIcon name="trash" :size="13" />
          Delete
        </button>
      </template>

      <button type="button" class="p-paybulk__close" aria-label="Clear selection" @click="emit('clear')">
        <PIcon name="close" :size="12" />
      </button>
    </div>
  </Transition>
</template>

<style scoped>
.p-paybulk {
  position: absolute;
  left: 50%;
  bottom: 18px;
  display: flex;
  align-items: center;
  gap: 2px;
  padding: 5px;
  border-radius: var(--r-4);
  background: var(--floating);
  box-shadow: var(--shadow-floating), inset 0 0 0 1px var(--line-strong);
  transform: translateX(-50%);
}

.p-paybulk__count {
  padding: 0 10px 0 8px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
  white-space: nowrap;
}

.p-paybulk__count b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-paybulk button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 11px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  white-space: nowrap;
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-paybulk button:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-paybulk button.is-danger {
  color: var(--err);
}

.p-paybulk .p-paybulk__close {
  width: 30px;
  padding: 0;
  justify-content: center;
}

.p-paybulk__sep {
  width: 1px;
  height: 18px;
  margin: 0 4px;
  background: var(--line);
}

.p-paybulk-enter-active,
.p-paybulk-leave-active {
  transition:
    opacity var(--dur) var(--ease-out),
    transform var(--dur) var(--ease-out);
}

.p-paybulk-enter-from,
.p-paybulk-leave-to {
  opacity: 0;
  transform: translate(-50%, 10px);
}
</style>
