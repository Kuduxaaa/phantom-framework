<script setup lang="ts">
/**
 * Sequencer: how unpredictable are the tokens an application issues?
 * Tokens come from the workspace's history (a cookie its responses set, a
 * response header, or a pattern in response bodies, from the flows a
 * history search finds) or are pasted one per line. The backend returns
 * statistics only, never the tokens, and the report says what statistics
 * cannot show.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { sequencerApi } from '@/api/resources'
import type { SequencerReport, SequencerSource } from '@/api/types'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import PSequencerReport from './PSequencerReport.vue'

type Origin = 'history' | 'paste'

const ORIGINS: { value: Origin; label: string }[] = [
  { value: 'history', label: 'From history' },
  { value: 'paste', label: 'Paste tokens' },
]

const KINDS: { value: SequencerSource['kind']; label: string }[] = [
  { value: 'cookie', label: 'Cookie' },
  { value: 'header', label: 'Header' },
  { value: 'body', label: 'Body pattern' },
]

const ui = useUiStore()
const workspace = useWorkspaceStore()

const origin = ref<Origin>('history')
const kind = ref<SequencerSource['kind']>('cookie')
const name = ref<string>('')
const pattern = ref<string>('')
const search = ref<string>('')
const limit = ref<number>(5000)
const pasted = ref<string>('')
const running = ref<boolean>(false)
const report = ref<SequencerReport | null>(null)

const lines = computed<string[]>(() => pasted.value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean))

const ready = computed<boolean>(() => {
  if (!workspace.ready || running.value) return false
  if (origin.value === 'paste') return lines.value.length > 0

  return kind.value === 'body' ? pattern.value.trim() !== '' : name.value.trim() !== ''
})

async function run(): Promise<void> {
  if (!ready.value || !workspace.ready) {
    return
  }

  running.value = true

  try {
    report.value = await sequencerApi.analyze(origin.value === 'paste'
      ? { samples: lines.value }
      : { source: { kind: kind.value, name: kind.value === 'body' ? null : name.value.trim(), pattern: kind.value === 'body' ? pattern.value : null, search: search.value.trim() || null, limit: limit.value } })
  } catch (error) {
    ui.fail(error)
  } finally {
    running.value = false
  }
}
</script>

<template>
  <div class="p-sequencer">
    <div class="p-sequencer__column">
      <header class="p-sequencer__head">
        <h1>Sequencer</h1>
        <p>Estimate how unpredictable session ids, CSRF or reset tokens are. Only statistics come back; the tokens never leave the backend.</p>
      </header>

      <form class="p-sequencer__form" @submit.prevent="run">
        <PSegmented v-model="origin" :options="ORIGINS" label="Where the tokens come from" />

        <template v-if="origin === 'history'">
          <div class="p-sequencer__row">
            <PSegmented v-model="kind" :options="KINDS" label="What to read" />
            <input v-if="kind !== 'body'" v-model="name" type="text" spellcheck="false" :placeholder="kind === 'cookie' ? 'Cookie name, e.g. session' : 'Header name, e.g. X-CSRF-Token'" :aria-label="kind === 'cookie' ? 'Cookie name' : 'Header name'" />
            <input v-else v-model="pattern" type="text" spellcheck="false" placeholder='Regular expression, group 1 is the token, e.g. name="csrf" value="([^"]+)"' aria-label="Body pattern" />
          </div>
          <div class="p-sequencer__row">
            <input v-model="search" type="search" spellcheck="false" placeholder="Which flows: a history search, e.g. /login source:browser (empty: all)" aria-label="History search" />
            <label class="p-sequencer__limit">
              <span>at most</span>
              <input v-model.number="limit" type="number" min="1" max="20000" aria-label="Most flows to read" />
              <span>flows</span>
            </label>
          </div>
        </template>

        <textarea v-else v-model="pasted" rows="8" spellcheck="false" placeholder="One token per line" aria-label="Tokens, one per line" />

        <div class="p-sequencer__actions">
          <span v-if="origin === 'paste'" class="p-sequencer__count">{{ lines.length.toLocaleString() }} tokens</span>
          <PButton variant="accent" size="md" type="submit" :disabled="!ready">{{ running ? 'Analysing…' : 'Analyse' }}</PButton>
        </div>
      </form>

      <PSequencerReport v-if="report" :report="report" />
    </div>
  </div>
</template>

<style scoped src="./sequencer.css"></style>
