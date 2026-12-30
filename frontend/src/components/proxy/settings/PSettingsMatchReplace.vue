<script setup lang="ts">
/**
 * Match and replace: rules that rewrite every message passing through
 * the proxy, whether intercept is on or not. The list is edited on a
 * local copy and saved as one ordered list; rules run top to bottom,
 * each on the result of the one before. The backend validates every
 * rule and names the one that is wrong.
 *
 * Under the list, a tester runs the draft rules on a message pasted as
 * raw HTTP (a request, or a response starting with `HTTP/`) and shows
 * the result, without saving anything.
 */

import { computed, onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PReplaceRuleRow from '@/components/proxy/rules/PReplaceRuleRow.vue'
import PSettingsCard from './PSettingsCard.vue'
import { matchReplaceApi } from '@/api/resources'
import type { ReplaceRule, ReplaceSample, ReplaceTestResult } from '@/api/rewriteTypes'
import { useUiStore } from '@/stores/ui'
import type { ReplaceRuleAction } from '@/utils/menus/replaceRule'

const MAX_RULES = 100

const ui = useUiStore()

const saved = ref<ReplaceRule[]>([])
const draft = ref<ReplaceRule[]>([])
const keys = ref<string[]>([])
const loading = ref<boolean>(true)
const saving = ref<boolean>(false)
const loadError = ref<string | null>(null)

const sample = ref<string>('GET https://example.com/api/me HTTP/1.1\nHost: example.com\nUser-Agent: Mozilla/5.0\n\n')
const result = ref<ReplaceTestResult | null>(null)
const testError = ref<string | null>(null)
const testing = ref<boolean>(false)

const dirty = computed<boolean>(() => JSON.stringify(draft.value) !== JSON.stringify(saved.value))

function reset(): void {
  draft.value = saved.value.map((rule) => ({ ...rule }))
  keys.value = draft.value.map((rule) => rule.id ?? crypto.randomUUID())
}

watch(saved, reset)

async function load(): Promise<void> {
  loading.value = true
  loadError.value = null

  try {
    saved.value = (await matchReplaceApi.rules()).rules
  } catch (error) {
    loadError.value = error instanceof Error ? error.message : String(error)
  } finally {
    loading.value = false
  }
}

onMounted(load)

function blank(): ReplaceRule {
  return { enabled: true, target: 'request', part: 'header', match: '', replace: '', regex: false, in_scope_only: false, comment: '' }
}

function add(): void {
  draft.value.push(blank())
  keys.value.push(crypto.randomUUID())
}

function move(index: number, to: number): void {
  const [rule] = draft.value.splice(index, 1)
  const [key] = keys.value.splice(index, 1)

  if (rule && key) {
    draft.value.splice(to, 0, rule)
    keys.value.splice(to, 0, key)
  }
}

/**
 * Run one menu or row action on a rule.
 */
function act(index: number, action: ReplaceRuleAction): void {
  const rule = draft.value[index]

  if (!rule) {
    return
  }

  if (action === 'toggle') {
    rule.enabled = !rule.enabled
  } else if (action === 'duplicate' && draft.value.length < MAX_RULES) {
    draft.value.splice(index + 1, 0, { ...rule, id: undefined })
    keys.value.splice(index + 1, 0, crypto.randomUUID())
  } else if (action === 'up' && index > 0) {
    move(index, index - 1)
  } else if (action === 'down' && index < draft.value.length - 1) {
    move(index, index + 1)
  } else if (action === 'remove') {
    draft.value.splice(index, 1)
    keys.value.splice(index, 1)
  }
}

async function save(): Promise<void> {
  saving.value = true

  try {
    saved.value = (await matchReplaceApi.save(draft.value)).rules

    const count = saved.value.length

    ui.notify(count ? `Saved ${count} match and replace ${count === 1 ? 'rule' : 'rules'}` : 'Match and replace rules cleared')
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

/**
 * Read pasted raw HTTP into a sample: the first line, header lines up to
 * the first blank line, then the body.
 */
function parse(raw: string): ReplaceSample | null {
  const text = raw.replace(/\r\n/g, '\n')
  const split = text.indexOf('\n\n')
  const head = (split === -1 ? text : text.slice(0, split)).split('\n')
  const body = split === -1 ? '' : text.slice(split + 2)
  const first = head.shift()?.trim() ?? ''
  const headers = head.filter((line) => line.includes(':')).map((line) => {
    const at = line.indexOf(':')

    return [line.slice(0, at).trim(), line.slice(at + 1).trim()] as [string, string]
  })

  const status = /^HTTP\/\S+\s+(\d{3})/.exec(first)

  if (status) {
    return { direction: 'response', method: 'GET', url: 'https://example.com/', headers, status_code: Number(status[1]), body }
  }

  const request = /^([A-Z]+)\s+(\S+)/.exec(first)
  const method = request?.[1]
  const target = request?.[2]

  if (!method || !target) {
    return null
  }

  const host = headers.find(([name]) => name.toLowerCase() === 'host')?.[1] ?? 'example.com'
  const url = /^https?:\/\//.test(target) ? target : `https://${host}${target.startsWith('/') ? '' : '/'}${target}`

  return { direction: 'request', method, url, headers, body }
}

async function test(): Promise<void> {
  const parsed = parse(sample.value)

  result.value = null
  testError.value = null

  if (!parsed) {
    testError.value = 'Paste a request ("GET /path HTTP/1.1") or a response ("HTTP/1.1 200 OK") with its headers.'

    return
  }

  testing.value = true

  try {
    result.value = await matchReplaceApi.test(draft.value, parsed)
  } catch (error) {
    testError.value = error instanceof Error ? error.message : String(error)
  } finally {
    testing.value = false
  }
}

const preview = computed<string>(() => {
  if (!result.value) {
    return ''
  }

  const lines = [result.value.first_line, ...result.value.headers.map(([name, value]) => `${name}: ${value}`)]

  return `${lines.join('\n')}\n\n${result.value.body}`
})
</script>

<template>
  <PSettingsCard
    icon="replace"
    title="Match and replace"
    text="Rewrite traffic as it passes through the proxy: add or change headers, swap text in bodies, change the request or status line. Rules run in order on every message, also while intercept is off."
  >
    <p v-if="loading" class="p-mr__note">Loading rules…</p>

    <div v-else-if="loadError" class="p-mr__note is-error">
      Couldn't load the rules: {{ loadError }}
      <PButton variant="ghost" size="sm" @click="load">Retry</PButton>
    </div>

    <template v-else>
      <div class="p-mr__head">
        <span>Rules</span>
        <small>{{ draft.length }} / {{ MAX_RULES }}</small>
      </div>

      <p v-if="!draft.length" class="p-mr__note">No rules. Traffic passes through unchanged.</p>

      <TransitionGroup name="p-mr__item" tag="div" class="p-mr__list">
        <PReplaceRuleRow
          v-for="(rule, index) in draft"
          :key="keys[index]"
          :rule="rule"
          :index="index"
          :count="draft.length"
          @action="(action) => act(index, action)"
        />
      </TransitionGroup>

      <div class="p-mr__actions">
        <button type="button" class="p-mr__add" :disabled="draft.length >= MAX_RULES" @click="add">
          <PIcon name="plus" :size="13" />
          Add rule
        </button>

        <Transition name="p-mr__fade">
          <div v-if="dirty" class="p-mr__save">
            <PButton variant="ghost" :disabled="saving" @click="reset">Discard</PButton>
            <PButton variant="accent" :disabled="saving" @click="save">{{ saving ? 'Saving…' : 'Save rules' }}</PButton>
          </div>
        </Transition>
      </div>

      <details class="p-mr__tester">
        <summary><PIcon name="chevron-right" :size="13" />Try the rules on a message</summary>

        <div class="p-mr__panes">
          <label class="p-mr__pane">
            <span>Message (raw HTTP)</span>
            <textarea v-model="sample" spellcheck="false" rows="8" aria-label="Message to test" />
          </label>

          <div class="p-mr__pane">
            <span>{{ result ? (result.changed ? 'After the rules' : 'No rule changed it') : 'Result' }}</span>
            <pre v-if="result" :class="{ 'is-same': !result.changed }">{{ preview }}</pre>
            <p v-else-if="testError" class="p-mr__note is-error">{{ testError }}</p>
            <p v-else class="p-mr__note">Runs the rules above, saved or not.</p>
          </div>
        </div>

        <PButton variant="ghost" size="sm" :disabled="testing" @click="test">{{ testing ? 'Running…' : 'Run' }}</PButton>
      </details>
    </template>
  </PSettingsCard>
</template>

<style scoped>
.p-mr__head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  font-size: 12px;
  font-weight: 500;
  color: var(--fg-muted);
}

.p-mr__head small {
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-mr__note {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-mr__note.is-error {
  color: var(--err);
}

.p-mr__list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-mr__actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.p-mr__add {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 12px;
  border-radius: var(--r-2);
  border: 1px dashed var(--line-strong);
  font-size: 12.5px;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease);
}

.p-mr__add:hover:not(:disabled) {
  color: var(--fg);
  border-color: var(--fg-faint);
}

.p-mr__save {
  display: flex;
  gap: 6px;
  margin-left: auto;
}

.p-mr__tester {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding-top: 12px;
  border-top: 1px solid var(--line-soft);
}

.p-mr__tester summary {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  list-style: none;
  cursor: pointer;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg-muted);
}

.p-mr__tester summary::-webkit-details-marker {
  display: none;
}

.p-mr__tester summary svg {
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-mr__tester[open] summary {
  margin-bottom: 10px;
}

.p-mr__tester[open] summary svg {
  transform: rotate(90deg);
}

.p-mr__panes {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 10px;
}

.p-mr__pane {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}

.p-mr__pane > span {
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-mr__pane textarea,
.p-mr__pane pre {
  min-height: 160px;
  margin: 0;
  padding: 10px 12px;
  border: 0;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.55;
  color: var(--fg);
  white-space: pre-wrap;
  word-break: break-all;
  resize: vertical;
  outline: none;
  overflow: auto;
}

.p-mr__pane textarea:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-mr__pane pre.is-same {
  color: var(--fg-subtle);
}

.p-mr__item-enter-active,
.p-mr__fade-enter-active,
.p-mr__fade-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-mr__item-enter-from,
.p-mr__fade-enter-from,
.p-mr__fade-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}

@media (max-width: 639.98px) {
  .p-mr__panes {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (prefers-reduced-motion: reduce) {
  .p-mr__item-enter-active,
  .p-mr__fade-enter-active,
  .p-mr__fade-leave-active {
    transition: none;
  }
}
</style>
