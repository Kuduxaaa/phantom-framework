<script setup lang="ts">
/**
 * Export, inside the note's ⋯ menu: this note as Markdown, an HTML page or
 * a PDF (print dialog), or every note as a zip, under the export
 * redaction policy (see `useNoteExport`).
 */

import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenuCheckboxItem,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
} from '@/components/ui/dropdown-menu'
import type { Note } from '@/api/notesTypes'
import { useNoteExport } from '@/composables/useNoteExport'

interface Props {
  note:  Note
  flush: () => Promise<void>
}

const props = defineProps<Props>()

const exporter = useNoteExport()
</script>

<template>
  <DropdownMenuSub @update:open="(open: boolean) => open && exporter.ensurePolicy()">
    <DropdownMenuSubTrigger :disabled="exporter.busy.value">
      <PIcon name="external" :size="14" />
      Export
    </DropdownMenuSubTrigger>

    <DropdownMenuSubContent class="w-60">
      <DropdownMenuLabel class="p-note-export__label">This note</DropdownMenuLabel>
      <DropdownMenuItem @select="exporter.run('markdown', props.note, props.flush)">Markdown (.md)</DropdownMenuItem>
      <DropdownMenuItem @select="exporter.run('html', props.note, props.flush)">HTML page (.html)</DropdownMenuItem>
      <DropdownMenuItem @select="exporter.run('pdf', props.note, props.flush)">PDF (print dialog)</DropdownMenuItem>

      <DropdownMenuSeparator class="bg-hair" />
      <DropdownMenuItem @select="exporter.run('zip', null, props.flush)">All notes (.zip)</DropdownMenuItem>

      <DropdownMenuSeparator class="bg-hair" />
      <DropdownMenuCheckboxItem v-if="exporter.canReveal.value" v-model="exporter.reveal.value" @select.prevent>Include credentials</DropdownMenuCheckboxItem>
      <p v-else class="p-note-export__hint">Credentials are masked in exports (Settings › Privacy).</p>
    </DropdownMenuSubContent>
  </DropdownMenuSub>
</template>

<style scoped>
.p-note-export__label {
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-faint);
}

.p-note-export__hint {
  margin: 0;
  padding: 6px 8px 4px;
  font-size: var(--t-sm);
  line-height: 1.45;
  color: var(--fg-faint);
}
</style>
