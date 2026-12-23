<script setup lang="ts">
/**
 * Earlier versions of one section, newest first: who wrote each, when
 * it was replaced, its title and how its length compares with the
 * section now. Pick one to read it as it rendered; Restore puts it back
 * (the version it replaces is kept, so a restore can be undone). Typing
 * bursts keep one version, so this is a history of drafts, not of
 * keystrokes. Every row has the same actions on right click and
 * Shift+F10. A final report reads versions but restores nothing.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { reportsApi } from '@/api/resources'
import type { NoteLink } from '@/api/notesTypes'
import type { ReportSection, SectionRevision } from '@/api/reportTypes'
import { useReportsStore } from '@/stores/reports'
import { useUiStore } from '@/stores/ui'
import { revisionMenu, type RevisionAction } from '@/utils/menus/report'
import { onMenuKey } from '@/utils/menuKey'
import { parseMarkdown } from '@/utils/notes/markdown'
import { fmtRel } from '@/utils/time'

interface Props {
  open:    boolean
  section: ReportSection
  locked:  boolean
  flush:   () => Promise<void>
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const reports = useReportsStore()
const ui = useUiStore()

const rows = ref<SectionRevision[]>([])
const loaded = ref<boolean>(false)
const chosen = ref<SectionRevision | null>(null)
const restoring = ref<boolean>(false)

const NO_LINKS = new Map<string, NoteLink>()

const blocks = computed(() => parseMarkdown(chosen.value?.body ?? ''))
const items = computed(() => revisionMenu(props.locked))

async function load(): Promise<void> {
  loaded.value = false

  const vaultId = reports.active?.vault_id

  try {
    await props.flush()
    rows.value = vaultId === undefined ? [] : await reportsApi.revisions(vaultId, props.section.report_id, props.section.id)
  } catch (failure) {
    rows.value = []
    ui.fail(failure)
  } finally {
    loaded.value = true
  }
}

watch(() => props.open, (open) => {
  if (open) {
    chosen.value = null
    void load()
  }
})

function delta(row: SectionRevision): string {
  const difference = row.body.length - props.section.body.length

  if (difference === 0) return 'same length as now'

  return `${Math.abs(difference).toLocaleString()} characters ${difference > 0 ? 'longer' : 'shorter'} than now`
}

function when(value: string | null): string {
  return value ? fmtRel(new Date(value)) : ''
}

async function restore(row: SectionRevision): Promise<void> {
  restoring.value = true

  try {
    await props.flush()
    await reports.restoreRevision(props.section.id, row.id)
    ui.notify('Version restored; the text it replaced is kept in History')
    emit('update:open', false)
  } catch (failure) {
    ui.fail(failure)
  } finally {
    restoring.value = false
  }
}

async function run(action: RevisionAction, row: SectionRevision): Promise<void> {
  if (action === 'view') {
    chosen.value = row
  } else if (action === 'restore') {
    await restore(row)
  } else {
    try {
      await navigator.clipboard.writeText(row.body)
      ui.notify('Text copied')
    } catch (failure) {
      ui.fail(failure)
    }
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="Section history"
    :description="chosen ? `${chosen.title} · written by ${chosen.actor}` : `Earlier versions of “${section.title}”. Restoring keeps the current text as a version too.`"
    @update:open="(value) => emit('update:open', value)"
  >
    <template v-if="chosen">
      <div class="p-revs__bar">
        <button type="button" class="p-revs__back" @click="chosen = null">← All versions</button>
        <PButton v-if="!locked" variant="secondary" size="md" :disabled="restoring" @click="restore(chosen)">{{ restoring ? 'Restoring…' : 'Restore this version' }}</PButton>
      </div>

      <h3 class="p-revs__title">{{ chosen.title }}</h3>

      <div class="p-revs__read" aria-label="Version text">
        <PNoteMarkdown v-if="chosen.body.trim()" :blocks="blocks" :reveal="false" :links="NO_LINKS" readonly />
        <p v-else class="p-revs__empty">This version had no text.</p>
      </div>
    </template>

    <template v-else>
      <p v-if="locked" class="p-revs__note">The report is final: versions can be read, not restored. Reopen it to restore one.</p>

      <p v-if="loaded && !rows.length" class="p-revs__empty">
        No earlier versions yet. One is kept when the text changes after a pause, when someone else (an agent, for example) changes it, and before every restore.
      </p>

      <ul class="p-revs__list" aria-label="Earlier versions">
        <li v-for="row in rows" :key="row.id">
          <ContextMenu :modal="false">
            <ContextMenuTrigger as-child>
              <button type="button" class="p-revs__item" @click="chosen = row" @keydown="onMenuKey">
                <span class="p-revs__who" :class="`is-${row.actor}`">{{ row.actor === 'agent' ? 'Agent' : 'You' }}</span>
                <span class="p-revs__main">
                  <span class="p-revs__name">{{ row.title }}</span>
                  <span class="p-revs__excerpt">{{ row.body.trim().slice(0, 140) || 'No text' }}</span>
                </span>
                <span class="p-revs__meta">
                  <time :datetime="row.created_at ?? undefined" :title="row.created_at ? new Date(row.created_at).toLocaleString() : undefined">replaced {{ when(row.created_at) }}</time>
                  <small>{{ delta(row) }}</small>
                </span>
              </button>
            </ContextMenuTrigger>

            <PObjectMenu :items="items" :label="row.title" @pick="(action: RevisionAction) => run(action, row)" />
          </ContextMenu>
        </li>
      </ul>
    </template>
  </PComposer>
</template>

<style scoped src="./revisions.css"></style>
