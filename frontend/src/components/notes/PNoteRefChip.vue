<script setup lang="ts">
/**
 * A reference to a research object inside a note: its kind and current
 * label, opening the object on click. A request also shows its number,
 * since several often share one address. A deleted or unreachable object is
 * shown struck through as missing and cannot be opened.
 */

import { computed } from 'vue'
import type { NoteLink, NoteLinkKind } from '@/api/notesTypes'
import { useOpenObject } from '@/composables/useOpenObject'
import { kindLabel } from '@/utils/notes/objects'
import { maskText } from '@/utils/secrets'

interface Props {
  kind:  NoteLinkKind
  id:    number
  alias: string | null
  link:  NoteLink | null
}

const props = defineProps<Props>()

const openObject = useOpenObject()

const exists = computed<boolean>(() => props.link?.exists ?? true)
const label = computed<string>(() => maskText(props.alias ?? props.link?.label ?? `${kindLabel(props.kind)} ${props.id}`))
</script>

<template>
  <button
    type="button"
    class="p-note-ref"
    :class="{ 'is-missing': !exists }"
    :disabled="!exists"
    :title="exists ? `Open ${kindLabel(kind).toLowerCase()} ${id}` : `${kindLabel(kind)} ${id} no longer exists`"
    @click="openObject(kind, id)"
  >
    <span class="p-note-ref__kind">{{ kindLabel(kind) }}{{ kind === 'flow' && link?.label && !alias ? ` #${id}` : '' }}</span>
    <span class="p-note-ref__label">{{ label }}</span>
    <span v-if="!exists" class="p-note-ref__missing">missing</span>
  </button>
</template>

<style scoped>
.p-note-ref {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  max-width: 100%;
  margin: 0 1px;
  padding: 1px 8px;
  border-radius: var(--r-2);
  background: var(--fill-2);
  font-size: 0.92em;
  line-height: 1.5;
  vertical-align: baseline;
  color: var(--fg);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-note-ref:hover:not(:disabled) {
  background: var(--active);
}

.p-note-ref__kind {
  flex-shrink: 0;
  white-space: nowrap;
  font-size: 0.78em;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-note-ref__label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 340px;
}

.p-note-ref.is-missing {
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  cursor: default;
}

.p-note-ref.is-missing .p-note-ref__kind,
.p-note-ref.is-missing .p-note-ref__label {
  color: var(--fg-faint);
  text-decoration: line-through;
}

.p-note-ref__missing {
  font-size: 0.78em;
  color: var(--fg-faint);
}
</style>
