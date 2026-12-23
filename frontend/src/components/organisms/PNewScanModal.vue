<script setup lang="ts">
/**
 * "New scan" panel — queues a scan of a target through the scans store.
 *
 * Picks the engines, narrows the signatures by severity and tag, and tunes
 * crawl depth and HTTP behaviour under More options. Backend refusals (an out-of-scope start
 * URL, for instance) are shown inline. Two-way bound via `v-model:open`.
 */
import PComposer from './PComposer.vue'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PSelect from '../atoms/PSelect.vue'
import PTextarea from '../atoms/PTextarea.vue'
import PToggle from '../atoms/PToggle.vue'
import PFilterChip from '../atoms/PFilterChip.vue'
import PIcon from '../atoms/PIcon.vue'
import PButton from '../atoms/PButton.vue'
import { useNewScanForm } from '@/composables/useNewScanForm'
import { toggle } from '@/utils/scanForm'

interface Props {
  open: boolean
  targetId?: number
  engines?: string[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

function close(): void {
  emit('update:open', false)
}

const {
  SEVERITIES,
  targetId,
  url,
  selectedEngines,
  severities,
  tags,
  depth,
  maxPages,
  concurrency,
  followRedirects,
  recordHistory,
  headers,
  environment,
  environmentOptions,
  account,
  accountOptions,
  error,
  submitting,
  available,
  scannable,
  targetOptions,
  target,
  canSubmit,
  submit,
} = useNewScanForm(props, close)
</script>

<template>
  <PComposer
    :open="open"
    title="New scan"
    description="Crawl a target and run signatures against what it finds. Requests stay inside your scope."
    @update:open="(v: boolean) => emit('update:open', v)"
  >
    <PFormField
      label="Target"
      required
      :hint="scannable.length ? undefined : 'Wildcard targets cannot be scanned directly. Add a concrete host first.'"
    >
      <PSelect v-model="targetId" :options="targetOptions" :disabled="!scannable.length" />
    </PFormField>

    <PFormField v-if="environmentOptions.length > 1" label="Where to run" hint="An execution environment runs the scan in its own network, within the networks it is approved for.">
      <PSelect v-model="environment" :options="environmentOptions" />
    </PFormField>

    <PFormField label="Start URL" required hint="Where the crawler begins. Must be in scope.">
      <PInput v-model="url" placeholder="https://api.example.com/" mono type="url" />
    </PFormField>

    <PFormField
      v-if="accountOptions.length > 1"
      label="Sign in as"
      :hint="environment ? 'A scan on an execution environment cannot use a session account.' : 'Every request carries the headers and cookies of the account. A scan the site keeps refusing stops and marks the account expired.'"
    >
      <PSelect v-model="account" :options="accountOptions" :disabled="Boolean(environment)" />
    </PFormField>

    <PFormField label="Engines" required>
      <div class="p-new-scan__chips">
        <PFilterChip
          v-for="engine in available"
          :key="engine.name"
          :active="selectedEngines.includes(engine.name)"
          :title="engine.description"
          @click="selectedEngines = toggle(selectedEngines, engine.name)"
        >{{ engine.title }}</PFilterChip>

        <span v-if="!available.length" class="p-new-scan__muted">
          No engines reported by the backend.
        </span>
      </div>
    </PFormField>

    <details class="p-new-scan__more">
      <summary><PIcon name="chevron-right" :size="13" />More options</summary>

      <div>
        <PFormField label="Severities" hint="Run only signatures of these severities. None selected runs all of them.">
          <div class="p-new-scan__chips">
            <PFilterChip
              v-for="sev in SEVERITIES"
              :key="sev"
              :active="severities.includes(sev)"
              @click="severities = toggle(severities, sev)"
            >{{ sev }}</PFilterChip>
          </div>
        </PFormField>

        <PFormField label="Tags" hint="Optional, comma separated. e.g., sqli, xss">
          <PInput v-model="tags" placeholder="sqli, xss" mono />
        </PFormField>

        <div class="p-new-scan__grid">
          <PFormField label="Crawl depth">
            <PInput v-model="depth" type="number" mono />
          </PFormField>

          <PFormField label="Max pages">
            <PInput v-model="maxPages" type="number" mono />
          </PFormField>

          <PFormField label="Concurrency">
            <PInput v-model="concurrency" type="number" mono />
          </PFormField>
        </div>

        <div class="p-new-scan__toggle-row">
          <PToggle v-model="followRedirects" aria-label="Follow redirects" />
          <span>Follow redirects</span>
        </div>

        <div class="p-new-scan__toggle-row">
          <PToggle v-model="recordHistory" aria-label="Record requests in history" />
          <span>Record requests in the proxy history</span>
        </div>

        <PFormField label="Extra headers" hint="Optional. One per line as Name: value. Sent with every request.">
          <PTextarea v-model="headers" :rows="3" mono placeholder="Authorization: Bearer …" />
        </PFormField>
      </div>
    </details>

    <p v-if="error" class="p-new-scan__error">{{ error }}</p>

    <template #footer>
      <PButton variant="ghost" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="!canSubmit" @click="submit">
        {{ submitting ? 'Starting…' : 'Start scan' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-new-scan__chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  align-items: center;
}

.p-new-scan__muted {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-new-scan__grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 10px;
}

.p-new-scan__more summary {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  font-weight: 500;
  color: var(--fg-subtle);
  cursor: pointer;
  list-style: none;
}

.p-new-scan__more summary::-webkit-details-marker {
  display: none;
}

.p-new-scan__more summary:hover {
  color: var(--fg);
}

.p-new-scan__more summary :deep(svg) {
  transition: transform var(--dur-fast) var(--ease);
}

.p-new-scan__more[open] summary :deep(svg) {
  transform: rotate(90deg);
}

.p-new-scan__more > div {
  display: flex;
  flex-direction: column;
  gap: 18px;
  padding-top: 18px;
}

.p-new-scan__toggle-row {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-new-scan__error {
  margin: 0;
  padding: 8px 10px;
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--err);
  background: var(--sev-critical-bg);
  border-radius: var(--r-2);
}

@media (max-width: 639.98px) {
  .p-new-scan__grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
