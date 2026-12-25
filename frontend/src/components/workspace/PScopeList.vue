<script setup lang="ts">
/**
 * One side of a workspace's scope (in or out) as entries: the value as
 * written, its kind, bounty eligibility, dates and the program's wording,
 * faded when it does not apply today. The add field checks host patterns
 * as you type (URLs, app ids and other entries go through with a kind);
 * Details opens kind, eligibility, dates and wording. Every row has a
 * right-click menu (edit, eligibility, copy, remove confirmed in place)
 * and a cross that removes it.
 * The parent saves on the backend.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { ScopeEligibility, ScopeEntry, ScopeEntryInput } from '@/api/types'
import { t } from '@/i18n'
import { PLATFORMS } from '@/utils/bounty'
import { scopeEntryMenu, type ScopeEntryAction } from '@/utils/menus/scopeEntry'
import { blankDetails, datesText, detailsOf, entryInput, type EntryDetails } from '@/utils/scopeEntries'
import { checkScopePattern, describePattern } from '@/utils/scopePatterns'
import PScopeEntryForm from './PScopeEntryForm.vue'

interface Props {
  title:       string
  tone:        'in' | 'out'
  entries:     ScopeEntry[]
  placeholder: string
  busy:        boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  add:    [entry: ScopeEntryInput]
  change: [entry: ScopeEntry, changes: Partial<ScopeEntryInput>]
  remove: [entry: ScopeEntry]
}>()

const draft = ref<string>('')
const details = ref<EntryDetails>(blankDetails())
const showDetails = ref<boolean>(false)
const editing = ref<number | null>(null)
const editDraft = ref<EntryDetails>(blankDetails())
const removing = ref<number | null>(null)

const effect = computed<'include' | 'exclude'>(() => (props.tone === 'in' ? 'include' : 'exclude'))
const free = computed<boolean>(() => details.value.kind === 'app' || details.value.kind === 'other' || details.value.kind === 'url' || /^[a-z][a-z0-9+.-]*:\/\//i.test(draft.value.trim()))
const check = computed(() => (draft.value.trim() && !free.value ? checkScopePattern(draft.value) : null))
const duplicate = computed<boolean>(() => props.entries.some((entry) => entry.value === draft.value.trim().toLowerCase() || (check.value && 'pattern' in check.value && entry.value === check.value.pattern)))
const invalid = computed<boolean>(() => Boolean(check.value && 'error' in check.value) || duplicate.value)

const hint = computed<string>(() => {
  if (!draft.value.trim()) {
    return ''
  }

  if (duplicate.value) {
    return t('workspace.scope.already')
  }

  if (free.value) {
    return t('workspace.scope.freeHint')
  }

  return check.value && 'error' in check.value ? check.value.error : check.value ? describePattern(check.value.pattern) : ''
})

/**
 * Where an entry came from: the platform it was imported from by name.
 */
function sourceText(source: string): string {
  const platform = PLATFORMS.find((item) => source === `import:${item.value}`)

  return platform ? t('workspace.scope.source', { name: platform.label }) : source
}

function add(): void {
  if (!draft.value.trim() || invalid.value) {
    return
  }

  const value = check.value && 'pattern' in check.value ? check.value.pattern : draft.value

  emit('add', entryInput(value, effect.value, details.value))
  draft.value = ''
  details.value = blankDetails()
  showDetails.value = false
}

function startEdit(entry: ScopeEntry): void {
  editing.value = entry.id
  editDraft.value = detailsOf(entry)
}

function saveEdit(entry: ScopeEntry): void {
  const input = entryInput(entry.value, entry.effect, editDraft.value)

  emit('change', entry, { kind: input.kind ?? entry.kind, eligibility: input.eligibility, note: input.note, starts_on: input.starts_on, ends_on: input.ends_on })
  editing.value = null
}

async function run(action: ScopeEntryAction, entry: ScopeEntry): Promise<void> {
  if (action === 'edit') {
    startEdit(entry)
  } else if (action.startsWith('eligibility:')) {
    emit('change', entry, { eligibility: action.split(':')[1] as ScopeEligibility })
  } else if (action === 'copy') {
    await navigator.clipboard.writeText(entry.value).catch(() => undefined)
  } else if (action === 'remove') {
    removing.value = entry.id
  }
}

function onKey(event: KeyboardEvent, entry: ScopeEntry): void {
  if (event.key === 'Delete') {
    event.preventDefault()
    removing.value = entry.id
  } else if (event.key === 'F2' || event.key === 'Enter') {
    event.preventDefault()
    startEdit(entry)
  }
}
</script>

<template>
  <div class="p-scope-list" :class="`is-${tone}`">
    <div class="p-scope-list__head">
      <span class="p-scope-list__dot" />
      <span class="p-scope-list__title">{{ title }}</span>
      <span class="p-scope-list__count">{{ entries.length }}</span>
    </div>

    <ul class="p-scope-list__rows">
      <li v-for="entry in entries" :key="entry.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-scope-row" :class="{ 'is-idle': !entry.in_effect }" tabindex="0" @keydown="onKey($event, entry)">
              <div class="p-scope-row__line">
                <span class="p-scope-row__value" :title="entry.value">{{ entry.value }}</span>
                <span class="p-scope-row__kind">{{ t(`workspace.scope.kinds.${entry.kind}`) }}</span>
                <span v-if="entry.eligibility !== 'unknown'" class="p-scope-row__mark" :class="`is-${entry.eligibility}`">{{ t(`workspace.scope.eligibility.${entry.eligibility}`) }}</span>
                <button type="button" class="p-scope-row__remove" :aria-label="`${t('workspace.scope.menu.remove')} ${entry.value}`" :title="t('workspace.scope.menu.remove')" @click="removing = entry.id" @keydown.stop><PIcon name="close" :size="12" /></button>
              </div>

              <div v-if="datesText(entry) || !entry.in_effect || entry.source !== 'manual' || entry.actor === 'agent'" class="p-scope-row__meta">
                <span v-if="!entry.in_effect">{{ t('workspace.scope.notInEffect') }}</span>
                <span v-if="datesText(entry)">{{ datesText(entry) }}</span>
                <span v-if="entry.source !== 'manual'">{{ sourceText(entry.source) }}</span>
                <span v-if="entry.actor === 'agent'">{{ t('workspace.scope.byAgent') }}</span>
              </div>

              <p v-if="entry.note && editing !== entry.id" class="p-scope-row__note">{{ entry.note }}</p>

              <div v-if="removing === entry.id" class="p-scope-row__confirm" role="alert">
                {{ t('workspace.scope.removeAsk') }}
                <button type="button" class="is-danger" :disabled="busy" @click="emit('remove', entry); removing = null">{{ t('workspace.scope.menu.remove') }}</button>
                <button type="button" @click="removing = null">{{ t('workspace.scope.keep') }}</button>
              </div>

              <template v-if="editing === entry.id">
                <PScopeEntryForm v-model="editDraft" />
                <div class="p-scope-row__edit-actions">
                  <button type="button" @click="editing = null">{{ t('workspace.scope.cancel') }}</button>
                  <button type="button" :disabled="busy" @click="saveEdit(entry)">{{ t('workspace.scope.saveEntry') }}</button>
                </div>
              </template>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="scopeEntryMenu(entry)" :label="entry.value" @pick="(action) => run(action, entry)" />
        </ContextMenu>
      </li>
    </ul>

    <form class="p-scope-list__add" :class="{ 'is-invalid': invalid }" @submit.prevent="add">
      <PIcon name="plus" :size="12" />
      <input v-model="draft" type="text" spellcheck="false" autocomplete="off" :placeholder="placeholder" :aria-label="t('workspace.scope.addTo', { side: title })" />
      <button v-if="draft.trim()" type="submit" :disabled="invalid || busy">{{ t('workspace.scope.add') }}</button>
    </form>

    <p v-if="hint" class="p-scope-list__hint">{{ hint }}</p>

    <button v-if="draft.trim() || showDetails" type="button" class="p-scope-list__more" :aria-expanded="showDetails" @click="showDetails = !showDetails">
      {{ showDetails ? t('workspace.scope.hideDetails') : t('workspace.scope.details') }}
    </button>
    <PScopeEntryForm v-if="showDetails" v-model="details" />
  </div>
</template>

<style scoped src="./scope-list.css"></style>
