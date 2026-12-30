<script setup lang="ts">
/**
 * One section in the contents: its title, a dot when something in it is
 * unfinished, open comments, and the handle that drags it (on hover). A
 * finding is set in under the overview with its severity and reference.
 * Deleting is asked in the row: Enter deletes, Escape keeps. Keys on the
 * row: Up/Down move between sections, Alt+Up/Down move this section,
 * Delete asks to delete it, Shift+F10 opens the right-click menu
 * (`utils/menus/report.ts`): open, attach, include or exclude, refresh a
 * finding section, move, delete.
 */

import { computed, nextTick, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { ReportSection } from '@/api/reportTypes'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { sectionMenu, type SectionAction } from '@/utils/menus/report'
import { onMenuKey } from '@/utils/menuKey'
import { sectionLevel, type SectionIssues } from '@/utils/reports/validation'

interface Props {
  section:    ReportSection
  number?:    string
  active:     boolean
  issues?:    SectionIssues
  locked:     boolean
  faded:      boolean
  confirming: boolean
  first?:     boolean
  last?:      boolean
}

const props = defineProps<Props>()

const agent = useAttachToAgent()

const emit = defineEmits<{
  select:  []
  include: []
  move:    [delta: number]
  step:    [delta: number]
  confirm: [start: boolean]
  remove:  []
  refresh: []
}>()

const keep = ref<HTMLButtonElement | null>(null)
const level = computed(() => sectionLevel(props.issues))
const count = computed<number>(() => (props.issues?.errors.length ?? 0) + (props.issues?.warnings.length ?? 0))
const items = computed(() => sectionMenu(props.section, { locked: props.locked, first: Boolean(props.first), last: Boolean(props.last) }))

function attach(): void {
  agent.attach([{ kind: 'report_section', id: props.section.id, label: props.section.title }])
}

function run(action: SectionAction): void {
  switch (action) {
    case 'open':    emit('select'); break
    case 'attach':  attach(); break
    case 'include':
    case 'exclude': emit('include'); break
    case 'refresh': emit('refresh'); break
    case 'up':      emit('move', -1); break
    case 'down':    emit('move', 1); break
    case 'delete':  emit('confirm', true); break
  }
}

watch(() => props.confirming, async (on) => {
  if (on) {
    await nextTick()
    keep.value?.focus()
  }
})

function onKey(event: KeyboardEvent): void {
  if ((event.key === 'ArrowUp' || event.key === 'ArrowDown') && !event.ctrlKey && !event.metaKey) {
    event.preventDefault()

    const delta = event.key === 'ArrowUp' ? -1 : 1

    if (event.altKey) {
      !props.locked && emit('move', delta)
    } else {
      emit('step', delta)
    }
  } else if (event.key === 'Delete' && !props.locked) {
    event.preventDefault()
    emit('confirm', true)
  } else {
    onMenuKey(event)
  }
}
</script>

<template>
  <ContextMenu :modal="false">
    <ContextMenuTrigger as-child>
      <div class="p-outline-row" :class="{ 'is-active': active, 'is-finding': section.kind === 'finding', 'is-excluded': !section.included, 'is-faded': faded, 'is-confirming': confirming }">
        <span v-if="!locked" class="p-outline-row__grip" aria-hidden="true" data-grip><PIcon name="grip" :size="12" /></span>

        <button
          type="button"
          class="p-outline-row__main"
          data-outline-row
          :aria-current="active ? 'true' : undefined"
          :aria-keyshortcuts="locked ? undefined : 'Alt+ArrowUp Alt+ArrowDown Delete'"
          @click="emit('select')"
          @keydown="onKey"
        >
          <span v-if="section.kind === 'finding'" class="p-outline-row__severity" :style="{ background: `var(--sev-${section.finding?.severity ?? 'info'}-fill)` }" :title="section.finding?.severity" />
          <span class="p-outline-row__title" :title="number ? `${number} · ${section.title}` : section.title">{{ section.title }}</span>
          <span v-if="!section.included || faded" class="p-outline-row__sub">{{ !section.included ? 'Left out' : 'Technical' }}</span>
          <span v-if="level" class="p-outline-row__dot" :class="`is-${level}`" :aria-label="`${count} ${count === 1 ? 'issue' : 'issues'}`" :title="`${count} ${count === 1 ? 'issue' : 'issues'}`" />
          <span v-if="section.open_comments" class="p-outline-row__comments" :aria-label="`${section.open_comments} open comments`"><PIcon name="comment" :size="11" />{{ section.open_comments }}</span>
        </button>

        <template v-if="confirming">
          <span class="p-outline-row__ask" @keydown.esc.stop.prevent="emit('confirm', false)">
            <button ref="keep" type="button" @click="emit('confirm', false)">Keep</button>
            <button type="button" class="is-danger" @click="emit('remove')">Delete</button>
          </span>
        </template>
      </div>
    </ContextMenuTrigger>

    <PObjectMenu :items="items" :label="section.title" @pick="run" />
  </ContextMenu>
</template>

<style scoped src="./outline-row.css"></style>
