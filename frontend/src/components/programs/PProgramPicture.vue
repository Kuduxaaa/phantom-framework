<script setup lang="ts">
/**
 * A program's picture, served by Phantom from the copy it keeps; the
 * program's initial stands in when there is none.
 */

import { computed, ref, watch } from 'vue'
import { API_BASE } from '@/api/http'

interface Props {
  program: { id: number; name: string; has_picture: boolean }
  size?:   number
}

const props = withDefaults(defineProps<Props>(), { size: 34 })

const failed = ref<boolean>(false)
const url = computed<string | null>(() => (props.program.has_picture && !failed.value ? `${API_BASE}/bounty/programs/${props.program.id}/picture` : null))

watch(() => props.program.id, () => {
  failed.value = false
})
</script>

<template>
  <span class="p-program-face" :style="{ width: `${size}px`, height: `${size}px`, borderRadius: `${Math.round(size * 0.3)}px`, fontSize: `${Math.round(size * 0.4)}px` }" aria-hidden="true">
    <img v-if="url" :src="url" alt="" loading="lazy" decoding="async" @error="failed = true" />
    <template v-else>{{ program.name.trim().charAt(0).toUpperCase() }}</template>
  </span>
</template>

<style scoped>
.p-program-face {
  flex-shrink: 0;
  display: grid;
  place-items: center;
  overflow: hidden;
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line);
  font-weight: 500;
  color: var(--fg-subtle);
}

.p-program-face img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}
</style>
