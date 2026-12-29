<script setup lang="ts">
/**
 * A tag as a small coloured chip: dot and name on a faint tinted fill.
 * With `removable` it shows a close button that emits `remove`.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { tagStyle } from '@/utils/tagColors'

interface Props {
  name:       string
  color:      string
  removable?: boolean
  compact?:   boolean
}

const props = withDefaults(defineProps<Props>(), {
  removable: false,
  compact:   false,
})

const emit = defineEmits<{ remove: [] }>()

const style = computed(() => tagStyle(props.color))
</script>

<template>
  <span class="p-tag" :class="{ 'is-compact': compact }" :style="style" :title="name">
    <span class="p-tag__dot" />
    <span class="p-tag__name">{{ name }}</span>
    <button v-if="removable" type="button" class="p-tag__remove" :aria-label="`Remove tag ${name}`" @click.stop="emit('remove')">
      <PIcon name="close" :size="10" />
    </button>
  </span>
</template>

<style scoped>
.p-tag {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  max-width: 100%;
  height: 22px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-sm);
  font-weight: 500;
  line-height: 1;
  white-space: nowrap;
  animation: p-tag-in var(--dur) var(--ease-out);
}

.p-tag.is-compact {
  height: 18px;
  gap: 5px;
  padding: 0 7px;
  font-size: var(--t-xs);
}

.p-tag__dot {
  width: 6px;
  height: 6px;
  flex-shrink: 0;
  border-radius: 50%;
  background: var(--tag);
}

.p-tag__name {
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-tag__remove {
  display: inline-flex;
  margin-right: -4px;
  padding: 2px;
  border-radius: 50%;
  color: inherit;
  opacity: 0.6;
  transition: opacity var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-tag__remove:hover {
  opacity: 1;
  background: color-mix(in srgb, var(--tag) 20%, transparent);
}

@keyframes p-tag-in {
  from {
    opacity: 0;
    transform: scale(0.92);
  }
}
</style>
