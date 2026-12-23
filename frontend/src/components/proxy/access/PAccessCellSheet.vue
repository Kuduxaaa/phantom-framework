<script setup lang="ts">
/**
 * One account's answer beside the owner's. The verdict and why it was
 * reached are stated plainly; "Open side by side" places both answers in
 * the Comparer, where the differences are shown exactly as every other
 * comparison. When the account reached the owner's data, one action
 * records a finding with both requests as evidence.
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { proxyApi } from '@/api/resources'
import type { AccessAccount, AccessCell, AccessRow } from '@/api/accessTypes'
import { useComparerStore } from '@/stores/comparer'
import { useAccessStore } from '@/stores/access'
import { useOpenObject } from '@/composables/useOpenObject'
import { VERDICT_LABEL } from '@/utils/access'
import { maskUrl } from '@/utils/secrets'

const props = defineProps<{ row: AccessRow; account: AccessAccount }>()

const emit = defineEmits<{ close: []; compared: [] }>()

const access = useAccessStore()
const comparer = useComparerStore()
const openObject = useOpenObject()

const ALARMS = new Set(['exposed', 'open', 'generic'])

const REASON: Record<string, string> = {
  exact:          'byte-for-byte the same answer',
  similar:        'the same answer but for parts that always change',
  other_person:   'a different account\'s data (an identifier differs)',
  other_data:     'different data',
  other_type:     'a different kind of answer',
  not_signed_in:  'refused: not signed in',
  not_found:      'refused: not found',
  says_denied:    'refused: the answer says access is denied',
  status:         'refused by status',
  other_status:   'a different status',
  redirect:       'a different redirect',
  server_error:   'the server errored',
  rate_limited:   'the server asked to slow down',
  network:        'no answer (network error)',
}

const cell = computed<AccessCell>(() => props.row.cells[props.account.key] ?? { verdict: 'waiting' } as AccessCell)

const leaked = computed<boolean>(() => {
  const trusted = access.current?.options.trusted.includes(props.account.key)

  return ALARMS.has(props.row.state) && cell.value.verdict === 'same' && props.account.key !== props.row.owner && !trusted
})

async function openSideBySide(): Promise<void> {
  const vault = access.requireVault()
  const owner = props.row.baseline_flow_id
  const theirs = cell.value.flow_id

  if (!theirs) {
    return
  }

  const [first, second] = await Promise.all([
    owner ? proxyApi.flow(vault, owner) : Promise.resolve(null),
    proxyApi.flow(vault, theirs),
  ])

  if (first) {
    await comparer.place(first, 'left')
  }

  await comparer.place(second, first ? 'right' : undefined)
  emit('compared')
}

async function record(): Promise<void> {
  const id = await access.recordFinding(props.row, props.account.key)

  if (id !== null) {
    openObject('finding', id)
    emit('close')
  }
}
</script>

<template>
  <aside class="p-access-sheet">
    <header>
      <div>
        <code>{{ maskUrl(`${row.method} ${row.path}`) }}</code>
        <small>{{ account.name }}<template v-if="account.role"> · {{ account.role }}</template></small>
      </div>
      <PButton variant="ghost" aria-label="Close" @click="emit('close')"><template #icon><PIcon name="close" :size="14" /></template></PButton>
    </header>

    <dl>
      <div><dt>Verdict</dt><dd>{{ VERDICT_LABEL[cell.verdict] }}</dd></div>
      <div><dt>Status</dt><dd>{{ cell.status ?? '—' }}</dd></div>
      <div v-if="cell.similarity !== null"><dt>Agreement</dt><dd>{{ cell.similarity }}%</dd></div>
      <div><dt>Why</dt><dd>{{ REASON[cell.reason ?? ''] ?? cell.reason ?? '—' }}</dd></div>
      <div v-if="cell.error"><dt>Error</dt><dd>{{ cell.error }}</dd></div>
    </dl>

    <p v-if="leaked" class="p-access-sheet__leak">This account got the owner's data. That is broken access control.</p>

    <footer>
      <PButton variant="secondary" :disabled="!cell.flow_id" @click="openSideBySide">
        <template #icon><PIcon name="layers" :size="12" /></template>
        Open side by side
      </PButton>
      <PButton v-if="leaked && !row.finding_id" variant="accent" @click="record">
        <template #icon><PIcon name="finding" :size="12" /></template>
        Record finding
      </PButton>
    </footer>
  </aside>
</template>

<style scoped>
.p-access-sheet {
  width: 320px;
  border-left: 1px solid var(--line-soft);
  display: flex;
  flex-direction: column;
  gap: 16px;
  padding: 14px 16px;
  overflow: auto;
}

.p-access-sheet header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}

.p-access-sheet code {
  display: block;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--fg);
  word-break: break-all;
}

.p-access-sheet header small {
  color: var(--fg-faint);
  font-size: 11.5px;
}

.p-access-sheet dl {
  display: grid;
  gap: 8px;
}

.p-access-sheet dl div {
  display: grid;
  grid-template-columns: 90px 1fr;
  gap: 8px;
  font-size: 12.5px;
}

.p-access-sheet dt {
  color: var(--fg-subtle);
}

.p-access-sheet dd {
  color: var(--fg);
}

.p-access-sheet__leak {
  font-size: 12.5px;
  color: var(--err);
}

.p-access-sheet footer {
  margin-top: auto;
  display: flex;
  gap: 8px;
  flex-wrap: wrap;
}
</style>
