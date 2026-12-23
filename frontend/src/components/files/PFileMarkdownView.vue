<script setup lang="ts">
/**
 * A Markdown file read as a page. Editing is the source view, one click
 * away in the bar; credentials are masked until shown there.
 */

import { computed, ref, watch } from 'vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import { filesApi } from '@/api/resources'
import type { VaultFile } from '@/api/fileTypes'
import { useUiStore } from '@/stores/ui'
import { parseMarkdown } from '@/utils/notes/markdown'

interface Props {
  file: VaultFile
}

const props = defineProps<Props>()

const ui = useUiStore()

const text = ref<string | null>(null)
const blocks = computed(() => parseMarkdown(text.value ?? ''))
const links = new Map()

watch(() => [props.file.id, props.file.version], async () => {
  try {
    text.value = (await filesApi.text(props.file.vault_id, props.file.id)).text
  } catch (error) {
    ui.fail(error)
  }
}, { immediate: true })
</script>

<template>
  <div class="p-file-md" :aria-busy="text === null">
    <PNoteMarkdown v-if="text" :blocks="blocks" :reveal="false" :links="links" readonly />
  </div>
</template>

<style scoped>
.p-file-md {
  padding-bottom: 80px;
  font-size: 15px;
  line-height: 1.75;
  color: var(--fg-muted);
  overflow-wrap: anywhere;
}

.p-file-md :deep(.p-md__p) {
  white-space: normal;
}
</style>
