<script setup lang="ts">
/**
 * In-place confirmation for deleting a tag: says how many objects carry
 * it, and keeps or deletes.
 */

interface Props {
  count: number
  busy:  boolean
}

defineProps<Props>()

const emit = defineEmits<{
  keep:   []
  remove: []
}>()
</script>

<template>
  <div class="p-tagrow__confirm">
    <span>{{ count ? `Removes it from ${count.toLocaleString()} ${count === 1 ? 'object' : 'objects'} and from saved views.` : 'Not used anywhere.' }}</span>
    <button type="button" :disabled="busy" @click="emit('keep')">Keep</button>
    <button type="button" class="is-danger" :disabled="busy" @click="emit('remove')">Delete</button>
  </div>
</template>

<style scoped>
.p-tagrow__confirm {
  display: flex;
  align-items: center;
  gap: 6px;
  padding-left: 24px;
}

.p-tagrow__confirm span {
  flex: 1;
  font-size: var(--t-sm);
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-tagrow__confirm button {
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-tagrow__confirm button.is-danger {
  color: var(--on-solid);
  background: var(--danger-solid);
}
</style>
