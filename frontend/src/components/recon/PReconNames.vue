<script setup lang="ts">
/**
 * The names under a host: which are live, where they point, what they
 * answer and whether they were scanned. Those in scope can be chosen and
 * scanned together.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import type { ReconName, ReconResult } from '@/api/reconTypes'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { counted } from '@/utils/scanView'

interface Props {
  found: NonNullable<ReconResult['subdomains']>
}

const props = defineProps<Props>()

const targets = useTargetsStore()
const scans = useScansStore()
const ui = useUiStore()

const query = ref<string>('')
const shown = ref<string>('all')
const chosen = ref<string[]>([])
const busy = ref<boolean>(false)

const live = (item: ReconName): boolean => item.addresses.length > 0

const choices = computed(() => [
  { value: 'all', label: 'All names', count: props.found.names.length },
  { value: 'live', label: 'Live', count: props.found.names.filter(live).length },
  { value: 'scope', label: 'In scope', count: props.found.names.filter((item) => item.in_scope).length },
])

const rows = computed<ReconName[]>(() => {
  const text = query.value.trim().toLowerCase()

  return props.found.names.filter((item) => (shown.value === 'all' || (shown.value === 'live' ? live(item) : item.in_scope))
    && (!text || [item.name, item.title, item.cname, ...item.addresses].some((value) => value?.toLowerCase().includes(text))))
})

const scanned = computed<Set<string>>(() => {
  const done = new Set(scans.items.map((scan) => scan.target_id))

  return new Set(targets.items.filter((target) => done.has(target.id)).map((target) => target.identifier.toLowerCase()))
})

const free = computed<string[]>(() => rows.value.filter((item) => item.in_scope && live(item)).map((item) => item.name))
const all = computed<boolean>(() => free.value.length > 0 && free.value.every((name) => chosen.value.includes(name)))

function toggleAll(): void {
  chosen.value = all.value ? chosen.value.filter((name) => !free.value.includes(name)) : [...new Set([...chosen.value, ...free.value])]
}

/**
 * Queue a scan of each chosen name, adding the targets that are missing.
 * What was queued leaves the choice, so a refusal keeps only the rest.
 */
async function scan(): Promise<void> {
  busy.value = true

  let started = 0

  try {
    for (const name of [...chosen.value]) {
      const target = targets.items.find((item) => item.identifier.toLowerCase() === name) ?? await targets.create({ identifier: name, target_type: 'WEB' })

      await scans.create({ target_id: target.id })
      chosen.value = chosen.value.filter((item) => item !== name)
      started += 1
    }
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }

  if (started) {
    ui.notify(`${counted(started, 'scan')} queued`)
  }
}
</script>

<template>
  <div class="p-rnames">
    <div class="p-rnames__bar">
      <PListFilter v-model:query="query" v-model:filter="shown" :choices="choices" placeholder="Filter names…" />
      <PButton v-if="chosen.length" variant="primary" :disabled="busy" @click="scan">Scan {{ counted(chosen.length, 'name') }}</PButton>
    </div>

    <p v-for="note in found.notes" :key="note" class="p-rnames__note">{{ note }}</p>

    <table v-if="rows.length">
      <thead>
        <tr>
          <th><input type="checkbox" :checked="all" :disabled="!free.length" aria-label="Choose every live name in scope" @change="toggleAll" /></th>
          <th>Name</th>
          <th class="is-address">Address</th>
          <th class="is-answer">Answer</th>
          <th class="is-scan">Scan</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="item in rows" :key="item.name" :class="{ 'is-dead': !live(item) }">
          <td><input v-model="chosen" type="checkbox" :value="item.name" :disabled="!item.in_scope" :aria-label="`Choose ${item.name}`" :title="item.in_scope ? undefined : 'Out of scope'" /></td>
          <td><strong>{{ item.name }}</strong><small v-if="item.title">{{ item.title }}</small></td>
          <td class="is-address">{{ item.addresses[0] ?? 'Does not resolve' }}<small v-if="item.cname">{{ item.cname }}</small></td>
          <td class="is-answer">{{ item.status ?? '' }}</td>
          <td class="is-scan">{{ !item.in_scope ? 'Out of scope' : scanned.has(item.name) ? 'Scanned' : 'Not yet' }}</td>
        </tr>
      </tbody>
    </table>
    <p v-else class="p-block__empty">{{ found.names.length ? 'No name matches.' : 'No siblings. An only child, apparently.' }}</p>

    <p v-if="found.total > found.names.length" class="p-rnames__note">{{ found.names.length }} of {{ found.total }} names are shown here; Assets has all of them.</p>
  </div>
</template>

<style scoped>
.p-rnames {
  container-type: inline-size;
}

.p-rnames__bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 36px;
  margin-bottom: 12px;
}

.p-rnames__bar > :first-child {
  flex: 1;
  max-width: 320px;
  margin: 0;
  padding: 0;
}

.p-rnames__note {
  margin: 0 0 12px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rnames table {
  width: 100%;
  border-collapse: collapse;
  table-layout: fixed;
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
}

.p-rnames th {
  height: 32px;
  padding: 0 12px;
  font-size: var(--t-sm);
  font-weight: 400;
  text-align: left;
  color: var(--fg-faint);
}

.p-rnames td {
  height: 48px;
  padding: 6px 12px;
  border-top: 1px solid var(--line-soft);
  color: var(--fg-subtle);
}

.p-rnames :is(th, td):first-child {
  width: 40px;
}

.p-rnames input {
  display: block;
  width: 15px;
  height: 15px;
  accent-color: var(--fg);
}

.p-rnames td > :is(strong, small) {
  display: block;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-rnames strong {
  font-weight: 500;
  color: var(--fg);
}

.p-rnames .is-dead strong {
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-rnames small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.is-address {
  width: 26%;
}

.is-answer {
  width: 80px;
}

.is-scan {
  width: 110px;
}

@container (max-width: 640px) {
  .is-address,
  .is-answer {
    display: none;
  }

  .is-scan {
    width: 100px;
  }
}
</style>
