<script setup lang="ts">
/**
 * The "create tag" row of the tag picker: the new name in its colour,
 * and the palette to pick that colour. Enter or a click creates it.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { TagColor } from '@/api/annotationTypes'
import { TAG_COLORS, tagHex } from '@/utils/tagColors'

interface Props {
  needle: string
  busy:   boolean
}

defineProps<Props>()

const color = defineModel<TagColor>('color', { required: true })

const emit = defineEmits<{ create: [] }>()
</script>

<template>
  <div class="p-tagpick__create">
    <button type="button" class="p-tagpick__row" :disabled="busy" @click="emit('create')">
      <PIcon name="plus" :size="13" />
      <span class="p-tagpick__name">Create <b :style="{ color: tagHex(color) }">{{ needle }}</b></span>
      <kbd>↵</kbd>
    </button>

    <div class="p-tagpick__colors" role="radiogroup" aria-label="Tag colour">
      <button
        v-for="item in TAG_COLORS"
        :key="item.value"
        type="button"
        role="radio"
        class="p-tagpick__swatch"
        :class="{ 'is-on': color === item.value }"
        :aria-checked="color === item.value"
        :aria-label="item.label"
        :style="{ background: item.hex }"
        @click="color = item.value"
      />
    </div>
  </div>
</template>

<style scoped>
.p-tagpick__row {
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  height: 30px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-base);
  color: var(--fg-muted);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-tagpick__row:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-tagpick__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-tagpick__create {
  margin-top: 4px;
  padding-top: 4px;
  border-top: 1px solid var(--line);
}

.p-tagpick__create kbd {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-tagpick__colors {
  display: flex;
  gap: 6px;
  padding: 6px 8px 6px 30px;
}

.p-tagpick__swatch {
  width: 14px;
  height: 14px;
  border-radius: 50%;
  opacity: 0.55;
  transition: opacity var(--dur-fast) var(--ease), transform var(--dur-fast) var(--ease-out), box-shadow var(--dur-fast) var(--ease);
  position: relative;
}

.p-tagpick__swatch::after {
  content: '';
  position: absolute;
  inset: -5px -5px;
}

.p-tagpick__swatch:hover {
  opacity: 0.9;
}

.p-tagpick__swatch.is-on {
  opacity: 1;
  transform: scale(1.12);
  box-shadow: 0 0 0 2px var(--floating), 0 0 0 3.5px currentColor;
  color: var(--fg-muted);
}
</style>
