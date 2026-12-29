<script setup lang="ts">
/**
 * The local CVE library: how old it is, an update, and a search over the
 * vulnerabilities CISA lists as exploited, each with its EPSS score.
 */

import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import { cvesApi } from '@/api/resources'
import type { CveEntry, CveLibrary } from '@/api/types'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { fmtRel } from '@/utils/time'

const ui = useUiStore()

const library = ref<CveLibrary | null>(null)
const found = ref<CveEntry[]>([])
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

async function update(): Promise<void> {
  busy.value = true

  try {
    library.value = await cvesApi.update()
    ui.notify(t('settings.cves.updated'))
    await search()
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

  await search()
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

    <template v-if="library.updated_at">
      <p class="p-cves__state">{{ t('settings.cves.state', { when: fmtRel(new Date(library.updated_at)), exploited: library.exploited.toLocaleString(), scored: library.scored.toLocaleString() }) }}</p>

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
  font-size: var(--t-base);
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-cves .p-cves__state {
  font-size: var(--t-sm);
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
  font-size: var(--t-base);
}

.p-cves__list code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-cves__list small {
  display: block;
  margin-top: 2px;
  font-size: var(--t-sm);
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
