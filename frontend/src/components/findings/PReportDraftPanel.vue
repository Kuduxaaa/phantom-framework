<script setup lang="ts">
/**
 * Prepare a finding's report for its bug bounty platform, in a side
 * panel: the readiness checks on top (scope against the program's latest
 * snapshot, program state, evidence, steps, impact, severity, credentials
 * in the text), the fields, and the Markdown to paste. Phantom never sends
 * it: **Copy Markdown** and **Open submission page** hand it to you, and
 * **I submitted it** only records that you did (asked twice). A handed-off
 * draft is not an accepted report.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PNoteMarkdown from '@/components/notes/PNoteMarkdown.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import { findingsApi } from '@/api/resources'
import type { NoteLink } from '@/api/notesTypes'
import type { ReportDraft, ReportDraftInput } from '@/api/findingTypes'
import { useUiStore } from '@/stores/ui'
import { parseMarkdown } from '@/utils/notes/markdown'

const props = defineProps<{ vaultId: number; findingId: number }>()

const open = defineModel<boolean>('open', { required: true })

const emit = defineEmits<{ changed: [draft: ReportDraft] }>()

const ui = useUiStore()

const NO_LINKS = new Map<string, NoteLink>()
const SEVERITIES = ['none', 'low', 'medium', 'high', 'critical']
const FIELDS = [
  { key: 'summary', label: 'Summary', rows: 3 },
  { key: 'steps', label: 'Steps to reproduce', rows: 6 },
  { key: 'impact', label: 'Impact', rows: 3 },
] as const

const draft = ref<ReportDraft | null>(null)
const form = ref<Required<{ [K in keyof ReportDraftInput]: string }>>({ title: '', asset: '', weakness: '', severity: '', summary: '', steps: '', impact: '' })
const saving = ref<boolean>(false)
const confirming = ref<boolean>(false)
const preview = ref<boolean>(false)

const blocks = computed(() => parseMarkdown(draft.value?.markdown ?? ''))
const failing = computed(() => draft.value?.checks.filter((check) => !check.ok) ?? [])

function fill(value: ReportDraft): void {
  draft.value = value
  form.value = {
    title: value.title, asset: value.asset ?? '', weakness: value.weakness ?? '', severity: value.severity ?? '',
    summary: value.summary ?? '', steps: value.steps ?? '', impact: value.impact ?? '',
  }
}

async function load(): Promise<void> {
  try {
    fill(await findingsApi.reportDraft(props.vaultId, props.findingId))
  } catch (error) {
    ui.fail(error)
  }
}

async function save(): Promise<void> {
  if (!draft.value) return

  const changes: ReportDraftInput = {}

  for (const key of Object.keys(form.value) as (keyof ReportDraftInput)[]) {
    if (form.value[key] !== (draft.value[key] ?? '')) {
      (changes as Record<string, string>)[key] = form.value[key]
    }
  }

  if (!Object.keys(changes).length) return

  saving.value = true

  try {
    const saved = await findingsApi.updateReportDraft(props.vaultId, props.findingId, changes)

    fill(saved)
    emit('changed', saved)
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

async function copy(): Promise<void> {
  await save()

  try {
    await navigator.clipboard.writeText(draft.value?.markdown ?? '')
    ui.notify('Report copied as Markdown')
  } catch (error) {
    ui.fail(error)
  }
}

async function handOff(): Promise<void> {
  if (!confirming.value) {
    confirming.value = true

    return
  }

  confirming.value = false

  try {
    const saved = await findingsApi.handOffReportDraft(props.vaultId, props.findingId)

    fill(saved)
    emit('changed', saved)
    ui.notify('Marked as submitted on the platform')
  } catch (error) {
    ui.fail(error)
  }
}

watch(open, (value) => value && load(), { immediate: true })
</script>

<template>
  <PComposer v-model:open="open" title="Report for the platform" :description="draft?.program_name ? `For ${draft.program_name} on ${draft.provider}. Phantom never sends it; you submit it there.` : 'No program is linked here; the report is prepared without a scope check.'" size="lg">
    <template v-if="draft">
      <section class="p-composer-section" aria-label="Readiness">
        <div class="p-draft__state" :class="draft.status === 'handed_off' ? 'is-handed' : draft.ready ? 'is-ready' : 'is-open'" role="status">
          <PIcon :name="draft.status === 'handed_off' ? 'send' : draft.ready ? 'check' : 'dot'" :size="13" />
          <span v-if="draft.status === 'handed_off'">You marked it submitted {{ new Date(draft.handed_off_at!).toLocaleString() }}. That is not acceptance; the platform's state shows once your reports sync.</span>
          <span v-else-if="draft.ready">Ready to hand off: no blocking check fails.</span>
          <span v-else>{{ failing.filter((check) => check.blocking).length }} blocking {{ failing.filter((check) => check.blocking).length === 1 ? 'check fails' : 'checks fail' }}.</span>
        </div>
        <ul class="p-draft__checks">
          <li v-for="check in draft.checks" :key="check.id" :class="check.ok ? 'is-ok' : check.blocking ? 'is-block' : 'is-warn'">
            <PIcon :name="check.ok ? 'check' : check.blocking ? 'close' : 'dot'" :size="12" />
            {{ check.message }}
          </li>
        </ul>
      </section>

      <section class="p-composer-section" aria-label="Report">
        <div class="p-composer-row">
          <label class="p-draft__field is-wide"><span>Title</span><input v-model="form.title" maxlength="300" @blur="save" /></label>
          <label class="p-draft__field"><span>Severity</span>
            <select v-model="form.severity" @change="save"><option v-for="value in SEVERITIES" :key="value" :value="value">{{ value }}</option></select>
          </label>
        </div>
        <div class="p-composer-row">
          <label class="p-draft__field is-wide"><span>Affected asset</span><input v-model="form.asset" spellcheck="false" placeholder="https://…" @blur="save" /></label>
          <label class="p-draft__field"><span>Weakness</span><input v-model="form.weakness" placeholder="CWE-639" @blur="save" /></label>
        </div>
        <label v-for="field in FIELDS" :key="field.key" class="p-draft__field">
          <span>{{ field.label }}</span>
          <textarea v-model="form[field.key]" :rows="field.rows" @blur="save" />
        </label>
      </section>

      <section class="p-composer-section" aria-label="Preview">
        <button type="button" class="p-draft__toggle" :aria-expanded="preview" @click="preview = !preview">
          <PIcon :name="preview ? 'chevron-down' : 'chevron-right'" :size="12" /> Preview as Markdown
        </button>
        <div v-if="preview" class="p-draft__preview"><PNoteMarkdown :blocks="blocks" :reveal="false" :links="NO_LINKS" readonly /></div>
      </section>
    </template>

    <template #footer="{ close }">
      <PButton variant="ghost" @click="close">Close</PButton>
      <PButton variant="ghost" :disabled="!draft || saving" @click="copy">Copy Markdown</PButton>
      <a v-if="draft?.submit_url" class="p-draft__link" :href="draft.submit_url" target="_blank" rel="noopener noreferrer" @click="save">Open submission page <PIcon name="external" :size="12" /></a>
      <PButton v-if="draft?.status !== 'handed_off'" :variant="confirming ? 'primary' : 'ghost'" :disabled="!draft" @click="handOff">{{ confirming ? 'Yes, I submitted it there' : 'I submitted it…' }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-draft__state {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--r-2);
  font-size: 13px;
}

.p-draft__state.is-ready {
  background: color-mix(in srgb, var(--ok) 12%, transparent);
}

.p-draft__state.is-open {
  background: color-mix(in srgb, var(--warn) 12%, transparent);
}

.p-draft__state.is-handed {
  background: var(--surface-2);
}

.p-draft__checks {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 10px 0 0;
  padding: 0;
  list-style: none;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-draft__checks li {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-draft__checks .is-ok :deep(svg) {
  color: var(--ok);
}

.p-draft__checks .is-block {
  color: var(--fg);
}

.p-draft__checks .is-block :deep(svg) {
  color: var(--err);
}

.p-draft__checks .is-warn :deep(svg) {
  color: var(--warn);
}

.p-draft__field {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 4px;
  margin-top: 10px;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-draft__field.is-wide {
  flex: 3;
}

.p-draft__field input,
.p-draft__field select,
.p-draft__field textarea {
  padding: 8px 10px;
  border: 0;
  border-radius: var(--r-1);
  outline: none;
  background: var(--bg-sunken);
  font: inherit;
  font-size: 13px;
  font-weight: 400;
  letter-spacing: normal;
  text-transform: none;
  color: var(--fg);
}

.p-draft__field textarea {
  resize: vertical;
  line-height: 1.5;
}

.p-draft__field :is(input, select, textarea):focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-draft__toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-draft__preview {
  margin-top: 10px;
  padding: 14px 16px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
}

.p-draft__link {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 0 10px;
  font-size: 13px;
  color: var(--fg-muted);
  text-decoration: none;
}

.p-draft__link:hover {
  color: var(--fg);
}
</style>
