<script setup lang="ts">
/**
 * Text with the search words highlighted. The text is rendered as text
 * nodes only, never as HTML, and it is the text as shown (masked), so a
 * highlight can never reveal a hidden credential.
 */

import { computed } from 'vue'
import { highlight } from '@/utils/notes/listView'

interface Props {
  text:  string
  query: string
}

const props = defineProps<Props>()

const segments = computed(() => highlight(props.text, props.query))
</script>

<template>
  <template v-for="(segment, index) in segments" :key="index">
    <mark v-if="segment.hit" class="p-hl">{{ segment.text }}</mark>
    <template v-else>{{ segment.text }}</template>
  </template>
</template>

<style scoped>
.p-hl {
  padding: 0 1px;
  border-radius: var(--r-1);
  background: var(--accent-soft);
  color: var(--fg);
}
</style>
