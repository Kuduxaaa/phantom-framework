<script setup lang="ts">
/**
 * The local CVE library: how old it is, an update, the CVEs published
 * lately (`PCveRecent`, hidden while searching), and a search over the
 * vulnerabilities CISA lists as exploited, each with its EPSS score.
 */

import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PCveRecent from './PCveRecent.vue'
import { cvesApi } from '@/api/resources'
import type { RecentCves } from '@/api/cveTypes'
import type { CveEntry, CveLibrary } from '@/api/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { fmtRel } from '@/utils/time'

const ui = useUiStore()

const library = ref<CveLibrary | null>(null)
const found = ref<CveEntry[]>([])
const recent = ref<RecentCves | null>(null)
const query = ref<string>('')
const busy = ref<boolean>(false)

let timer: number | undefined
let asked = 0

/**
 * Search the local copy; an answer that a newer search overtook is dropped.
 */
async function search(): Promise<void> {
  const turn = ++asked

  try {
    const rows = await cvesApi.search(query.value.trim())

    if (turn === asked) {
      found.value = rows
    }
  } catch (error) {
    ui.fail(error)
  }
}

/**
 * Read the new CVEs; the page stands without them when that fails.
 */
async function readRecent(): Promise<void> {
  try {
    recent.value = await cvesApi.recent()
  } catch (error) {
    ui.fail(error)
  }
}

async function update(): Promise<void> {
  busy.value = true

  try {
    library.value = await cvesApi.update()
    ui.notify(t('settings.cves.updated'))
    await Promise.all([search(), readRecent()])
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function chance(entry: CveEntry): string {
  return entry.epss === null ? '–' : `${(entry.epss * 100).toFixed(1)}%`
}

watch(query, () => {
  window.clearTimeout(timer)
  timer = window.setTimeout(search, 200)
})

onMounted(async () => {
  try {
    library.value = await cvesApi.status()
  } catch (error) {
    ui.fail(error)
  }

  await Promise.all([search(), readRecent()])
})

onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <div v-if="library" class="p-cves">
    <div class="p-cves__bar">
      <PInput v-if="library.updated_at" v-model="query" :placeholder="t('settings.cves.search')" :aria-label="t('settings.cves.search')" />
      <p v-else>{{ t('settings.cves.empty') }}</p>
      <PButton :variant="library.updated_at ? 'secondary' : 'accent'" :disabled="busy" @click="update">{{ busy ? t('settings.cves.updating') : t(library.updated_at ? 'settings.cves.update' : 'settings.cves.download') }}</PButton>
    </div>

    <p v-if="busy" class="p-cves__state">{{ t('settings.cves.slow') }}</p>

    <template v-if="library.updated_at">
      <p class="p-cves__state">{{ t('settings.cves.state', { when: fmtRel(new Date(library.updated_at)), exploited: library.exploited.toLocaleString(), scored: library.scored.toLocaleString() }) }}</p>

      <PCveRecent v-if="recent && !query.trim()" :recent="recent" :failed="library.recent_failed === true" />

      <h2 v-if="recent && !query.trim()">{{ t('settings.cves.exploited') }}</h2>

      <ul v-if="found.length" class="p-cves__list">
        <li v-for="entry in found" :key="entry.cve_id">
          <code>{{ entry.cve_id }}</code>
          <span :title="entry.action ?? undefined">{{ entry.name ?? t('settings.cves.unlisted') }}<small v-if="entry.vendor">{{ entry.vendor }} · {{ entry.product }}</small></span>
          <b :title="t('settings.cves.epss')"><small>EPSS</small>{{ chance(entry) }}</b>
        </li>
      </ul>
      <p v-else class="p-cves__state">{{ t('settings.cves.none') }}</p>
    </template>
  </div>
</template>

<style scoped>
.p-cves {
  display: grid;
  gap: 14px;
}

.p-cves__bar {
  display: flex;
  gap: 10px;
  align-items: center;
  justify-content: space-between;
}

.p-cves__bar > :first-child {
  flex: 1;
}

.p-cves p {
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-cves h2 {
  margin: 14px 0 -4px;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-cves .p-cves__state {
  font-size: 12px;
  color: var(--fg-faint);
}

.p-cves__list {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-cves__list li {
  display: grid;
  grid-template-columns: 130px minmax(0, 1fr) auto;
  gap: 14px;
  align-items: baseline;
  padding: 10px 0;
  border-bottom: 1px solid var(--line-soft);
  font-size: 13px;
}

.p-cves__list code {
  font-family: var(--font-mono);
  font-size: 12px;
}

.p-cves__list small {
  display: block;
  margin-top: 2px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-cves__list b {
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  text-align: right;
}

.p-cves__list b small {
  font-weight: 400;
}
</style>
