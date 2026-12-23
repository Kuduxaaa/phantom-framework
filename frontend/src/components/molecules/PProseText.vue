<script setup lang="ts">
/**
 * Prose read as Markdown: findings are written in it and reports print
 * it so. References (`[[flow:3]]`) become chips named after what they
 * point at, when this window has loaded it, and open it on click.
 */

import { computed } from 'vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import type { NoteLink } from '@/api/notesTypes'
import { useRefSources } from '@/composables/useRefSources'
import { describeRef } from '@/utils/agent/refDescribe'
import { parseMarkdown } from '@/utils/notes/markdown'

const props = defineProps<{ text: string }>()

const REFERENCE = /\[\[(flow|finding|target|note):(\d+)/g

const sources = useRefSources()

const blocks = computed(() => parseMarkdown(props.text))

const links = computed(() => new Map<string, NoteLink>([...props.text.matchAll(REFERENCE)].flatMap((match) => {
  const kind = match[1] as 'flow' | 'finding' | 'target' | 'note'
  const id = Number(match[2])
  const label = describeRef({ kind, id }, sources.value)

  return label ? [[`${kind}:${id}`, { kind, id, label, exists: true } as NoteLink]] : []
})))
</script>

<template>
  <PNoteMarkdown :blocks="blocks" :reveal="false" :links="links" readonly />
</template>
