<script setup lang="ts">
/**
 * One section of the report, written in place in the document: its
 * heading and its text, the notes' live Markdown editor (`[[` links, `/`
 * blocks, selection toolbar), which autosaves; Ctrl/Cmd+S saves at once.
 * Text still from the template is faded until it is changed. A finding
 * section shows its finding live above the text; generated sections say
 * what the report adds after it. Final reports are read-only. Moving,
 * leaving out, earlier versions and delete are in the section's ⋯ menu.
 */

import { computed, ref, toRef } from 'vue'
import { useEventListener } from '@vueuse/core'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { DropdownMenu, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import PNoteLiveEditor from '@/components/notes/PNoteLiveEditor.vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import type { NoteLink } from '@/api/notesTypes'
import type { Report, ReportSection } from '@/api/reportTypes'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { useReadAgentMark } from '@/composables/useAgentMark'
import { useOpenObject } from '@/composables/useOpenObject'
import { useSectionAutosave } from '@/composables/useSectionAutosave'
import { sectionMenu, type SectionAction } from '@/utils/menus/report'
import { isLinkKind } from '@/utils/notes/links'
import { parseMarkdown } from '@/utils/notes/markdown'
import { findingNumbers } from '@/utils/reports/finding'
import { GENERATED_KINDS } from '@/utils/reports/kinds'
import type { SectionIssues } from '@/utils/reports/validation'
import PReportFindingCard from './PReportFindingCard.vue'
import PReportSectionHistory from './PReportSectionHistory.vue'
import { isKey } from '@/utils/keys'

interface Props {
  report:  Report
  section: ReportSection
  issues?: SectionIssues
  first:   boolean
  last:    boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ run: [action: SectionAction] }>()

const GENERATED: Record<string, string> = {
  findings: 'The severity counts and the table of findings follow here.',
  evidence: 'Every finding’s requests follow here.',
  retest:   'A table of what was fixed and what is still open follows here.',
  appendix: 'A table of sources follows here: each finding’s Phantom id and its requests.',
}

const locked = computed<boolean>(() => props.report.locked)
const { title, body, state, savedAt, dirty, problem, conflict, save, keepMine, loadTheirs } = useSectionAutosave(toRef(props, 'section'), locked)
const openObject = useOpenObject()
const agent = useAttachToAgent()
const reading = ref<HTMLElement | null>(null)
const historyOpen = ref<boolean>(false)

useReadAgentMark(reading, () => `report_section:${props.section.id}`, () => body.value)

const number = computed<string | undefined>(() => findingNumbers(props.report.sections).get(props.section.id))
const links = computed(() => new Map<string, NoteLink>(props.section.links.map((link) => [`${link.kind}:${link.id}`, link])))
const blocks = computed(() => parseMarkdown(body.value))
const starter = computed<boolean>(() => Boolean(props.issues?.warnings.some((issue) => issue.code === 'starter_text')) && !dirty.value)
const issueList = computed(() => [...(props.issues?.errors ?? []), ...(props.issues?.warnings ?? [])].filter((issue) => issue.code !== 'starter_text'))
const confirming = ref<boolean>(false)

const items = computed(() => {
  const menu = sectionMenu(props.section, { locked: locked.value, first: props.first, last: props.last }).filter((item) => item.id !== 'open')

  return [...menu.slice(0, 1), { id: 'history' as const, label: 'Earlier versions', icon: 'clock' as const }, ...menu.slice(1)]
})

function run(action: SectionAction | 'history'): void {
  if (action === 'history') {
    historyOpen.value = true
  } else if (action === 'attach') {
    agent.attach([{ kind: 'report_section', id: props.section.id, label: props.section.title }])
  } else if (action === 'delete') {
    confirming.value = true
  } else {
    emit('run', action)
  }
}

const stateLabel = computed<string>(() => {
  if (state.value === 'saving') return 'Saving…'
  if (state.value === 'error') return 'Not saved'
  if (state.value === 'conflict') return 'Changed elsewhere'
  return ''
})

function open(kindName: string, id: number): void {
  if (isLinkKind(kindName)) {
    openObject(kindName, id)
  }
}

useEventListener(window, 'keydown', (event: KeyboardEvent) => {
  if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && isKey(event, 's')) {
    event.preventDefault()
    dirty.value && void save()
  }
})

defineExpose({ flush: save })
</script>

<template>
  <article class="p-section" :class="{ 'is-excluded': !section.included, 'is-starter': starter }" :aria-label="`Section: ${section.title}`" :data-doc-section="section.id">
    <header class="p-section__head">
      <span v-if="number" class="p-section__number">{{ number }}</span>
      <input v-model="title" class="p-section__title" type="text" maxlength="200" placeholder="Section title" aria-label="Section title" :readonly="locked" />
      <span :key="savedAt" class="p-section__state" :class="`is-${state}`" :title="problem || undefined" aria-live="polite">{{ stateLabel }}</span>

      <DropdownMenu>
        <DropdownMenuTrigger as-child>
          <button type="button" class="p-section__more" :aria-label="`Actions for ${section.title}`"><PIcon name="more" :size="15" /></button>
        </DropdownMenuTrigger>
        <PObjectMenu variant="dropdown" :items="items" @pick="run" />
      </DropdownMenu>
    </header>

    <PRowConfirm v-if="confirming" :message="`Delete ${section.title}?`" :busy="false" :height="44" @keep="confirming = false" @confirm="emit('run', 'delete')" />

    <div v-if="conflict" class="p-section__conflict" role="alert">
      <span>{{ conflict.actor === 'agent' ? 'An agent' : 'Someone' }} saved this section while you were editing. Your edits are not saved yet.</span>
      <button type="button" @click="keepMine">Keep mine</button>
      <button type="button" @click="loadTheirs">Load theirs</button>
    </div>

    <p v-if="!section.included" class="p-section__aside">Left out of the report.</p>
    <p v-for="issue in issueList" :key="issue.code" class="p-section__aside" :class="`is-${issue.level}`">{{ issue.message }}</p>

    <PReportFindingCard v-if="section.kind === 'finding'" :report="report" :section="section" />

    <div v-if="locked" ref="reading" class="p-section__read" aria-label="Section text">
      <PNoteMarkdown v-if="body.trim()" :blocks="blocks" :reveal="false" :links="links" readonly />
    </div>

    <PNoteLiveEditor
      v-else
      v-model="body"
      class="p-section__editor"
      :note-id="null"
      mode="live"
      :links="section.links"
      :mark-key="`report_section:${section.id}`"
      :placeholder="section.kind === 'finding' ? 'Add anything else about this finding…' : 'Write here…'"
      @open="open"
    />

    <p v-if="GENERATED_KINDS.has(section.kind)" class="p-section__aside">{{ GENERATED[section.kind] }}</p>
    <p v-if="section.note_id !== null" class="p-section__aside">
      The note itself follows here. <button type="button" @click="open('note', section.note_id)">Open note</button>
    </p>

    <PReportSectionHistory v-model:open="historyOpen" :section="section" :locked="locked" :flush="save" />
  </article>
</template>

<style scoped src="./section.css"></style>
