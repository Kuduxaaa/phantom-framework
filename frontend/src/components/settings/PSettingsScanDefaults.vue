<script setup lang="ts">
/**
 * Scan defaults: the engines, crawl limits, signature severities
 * and tags, and HTTP behaviour a new scan starts from. The new-scan form opens with
 * them; a scan started through the API or by an agent without its own
 * configuration uses them as saved. Session accounts and extra headers
 * are chosen per scan, never here.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { scansApi } from '@/api/resources'
import type { EngineInfo, ScanConfig, Severity } from '@/api/types'
import { useUiStore } from '@/stores/ui'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const ui = useUiStore()

const engines = ref<EngineInfo[]>([])
const saved = ref<ScanConfig | null>(null)
const draft = ref<ScanConfig | null>(null)
const busy = ref<boolean>(false)

const dirty = computed<boolean>(() => JSON.stringify(draft.value) !== JSON.stringify(saved.value))

function adopt(value: ScanConfig): void {
  saved.value = value
  draft.value = JSON.parse(JSON.stringify(value)) as ScanConfig
}

onMounted(async () => {
  try {
    const [list, current] = await Promise.all([scansApi.engines(), scansApi.defaults()])

    engines.value = list
    adopt(current)
  } catch (error) {
    ui.fail(error)
  }
})

function toggle<T>(list: T[], value: T): void {
  const index = list.indexOf(value)

  if (index >= 0) {
    list.splice(index, 1)
  } else {
    list.push(value)
  }
}

function number(value: string, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(value, 10)

  return Number.isFinite(parsed) ? Math.min(max, Math.max(min, parsed)) : fallback
}

function setTags(event: Event): void {
  if (draft.value) {
    draft.value.signatures.tags = (event.target as HTMLInputElement).value.split(',').map((tag) => tag.trim()).filter(Boolean)
  }
}

async function save(): Promise<void> {
  if (!draft.value) {
    return
  }

  busy.value = true

  try {
    adopt(await scansApi.setDefaults(draft.value))
    ui.notify('Scan defaults saved')
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div v-if="draft" class="p-scan-defaults">
    <PFormField label="Engines" hint="Run in this order.">
      <div class="p-scan-defaults__chips" role="group" aria-label="Engines">
        <button
          v-for="engine in engines"
          :key="engine.name"
          type="button"
          class="p-scan-defaults__chip"
          :class="{ 'is-on': draft.engines.includes(engine.name) }"
          :aria-pressed="draft.engines.includes(engine.name)"
          :disabled="draft.engines.length === 1 && draft.engines.includes(engine.name)"
          @click="toggle(draft.engines, engine.name)"
        >
          {{ engine.title }}
        </button>
      </div>
    </PFormField>

    <PFormField label="Severities" hint="None selected runs every active signature.">
      <div class="p-scan-defaults__chips" role="group" aria-label="Severities">
        <button
          v-for="severity in SEVERITIES"
          :key="severity"
          type="button"
          class="p-scan-defaults__chip"
          :class="{ 'is-on': draft.signatures.severities.includes(severity) }"
          :aria-pressed="draft.signatures.severities.includes(severity)"
          @click="toggle(draft.signatures.severities, severity)"
        >
          {{ severity }}
        </button>
      </div>
    </PFormField>

    <PFormField label="Tags" hint="Only signatures with one of these, comma separated. Empty runs all of them.">
      <PInput :model-value="draft.signatures.tags.join(', ')" placeholder="sqli, xss" mono @change="setTags" />
    </PFormField>

    <div class="p-scan-defaults__grid">
      <PFormField label="Crawl depth" hint="0 to 10">
        <PInput :model-value="String(draft.crawl.depth)" type="number" @update:model-value="(value) => draft && (draft.crawl.depth = number(value, 3, 0, 10))" />
      </PFormField>

      <PFormField label="Pages at most" hint="1 to 5000">
        <PInput :model-value="String(draft.crawl.max_pages)" type="number" @update:model-value="(value) => draft && (draft.crawl.max_pages = number(value, 100, 1, 5000))" />
      </PFormField>

      <PFormField label="Parallel requests" hint="1 to 200">
        <PInput :model-value="String(draft.http.concurrency)" type="number" @update:model-value="(value) => draft && (draft.http.concurrency = number(value, 10, 1, 200))" />
      </PFormField>

      <PFormField label="Requests per second" hint="1 to 1000, empty for no limit">
        <PInput :model-value="String(draft.http.requests_per_second ?? '')" type="number" placeholder="No limit" @update:model-value="(value) => draft && (draft.http.requests_per_second = value.trim() ? number(value, 1, 1, 1000) : null)" />
      </PFormField>

      <PFormField label="Timeout (seconds)" hint="1 to 300">
        <PInput :model-value="String(draft.http.timeout)" type="number" @update:model-value="(value) => draft && (draft.http.timeout = number(value, 15, 1, 300))" />
      </PFormField>
    </div>

    <label class="p-scan-defaults__switch">
      <PToggle v-model="draft.http.follow_redirects" aria-label="Follow redirects" />
      <span>Follow redirects</span>
    </label>

    <label class="p-scan-defaults__switch">
      <PToggle :model-value="Boolean(draft.http.record_history)" aria-label="Record requests in HTTP history" @update:model-value="(value) => draft && (draft.http.record_history = value)" />
      <span>Record requests in HTTP history</span>
    </label>

    <div class="p-scan-defaults__actions">
      <PButton variant="ghost" :disabled="busy || !dirty" @click="saved && adopt(saved)">Discard</PButton>
      <PButton variant="accent" :disabled="busy || !dirty" @click="save">{{ busy ? 'Saving…' : 'Save defaults' }}</PButton>
    </div>
  </div>
</template>

<style scoped>
.p-scan-defaults {
  display: flex;
  flex-direction: column;
  gap: 18px;
  max-width: var(--page-text);
}

.p-scan-defaults__chips {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.p-scan-defaults__chip {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-full);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  text-transform: capitalize;
  transition:
    color var(--dur-fast) var(--ease),
    background var(--dur-fast) var(--ease);
}

.p-scan-defaults__chip.is-on {
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--fg);
}

.p-scan-defaults__chip:disabled {
  cursor: default;
}

.p-scan-defaults__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.p-scan-defaults__switch {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-scan-defaults__actions {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}

@media (max-width: 639.98px) {
  .p-scan-defaults__grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
