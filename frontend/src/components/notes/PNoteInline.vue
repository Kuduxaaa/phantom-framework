<script setup lang="ts">
/**
 * Inline nodes of the note preview, rendered as elements and text only.
 * Text is masked with the shared secret rules unless the note is
 * revealed; references become chips; links open in a new tab with
 * noopener.
 */

import type { NoteLink } from '@/api/notesTypes'
import type { Inline } from '@/utils/notes/inline'
import { maskText } from '@/utils/secrets'
import PNoteRefChip from './PNoteRefChip.vue'

interface Props {
  nodes:  Inline[]
  reveal: boolean
  links:  Map<string, NoteLink>
}

const props = defineProps<Props>()

function shown(text: string): string {
  return props.reveal ? text : maskText(text)
}
</script>

<template>
  <template v-for="(node, index) in nodes" :key="index">
    <template v-if="node.type === 'text'">{{ shown(node.text) }}</template>
    <code v-else-if="node.type === 'code'" class="p-note-code">{{ shown(node.text) }}</code>
    <strong v-else-if="node.type === 'strong'"><PNoteInline :nodes="node.children" :reveal="reveal" :links="links" /></strong>
    <em v-else-if="node.type === 'em'"><PNoteInline :nodes="node.children" :reveal="reveal" :links="links" /></em>
    <a v-else-if="node.type === 'link'" :href="node.href" target="_blank" rel="noopener noreferrer nofollow" class="p-note-link">
      <PNoteInline :nodes="node.children" :reveal="reveal" :links="links" />
    </a>
    <PNoteRefChip v-else-if="node.type === 'ref'" :kind="node.kind" :id="node.id" :alias="node.alias" :link="links.get(`${node.kind}:${node.id}`) ?? null" />
  </template>
</template>

<style scoped>
.p-note-code {
  padding: 1px 6px;
  border-radius: var(--r-1);
  background: var(--surface-3);
  font-family: var(--font-mono);
  font-size: 0.88em;
  color: var(--fg);
}

.p-note-link {
  color: var(--fg);
  text-decoration: underline;
  text-decoration-color: color-mix(in srgb, var(--accent) 60%, transparent);
  text-underline-offset: 3px;
  transition: text-decoration-color var(--dur-fast) var(--ease);
}

.p-note-link:hover {
  text-decoration-color: var(--accent);
}
</style>
