<script setup lang="ts">
/**
 * The matrix of an access check: requests down, accounts across, each
 * cell saying plainly what that account got. The rows that matter come
 * first (the backend orders them), so the few accounts that reached the
 * owner's data sit at the top. A cell opens both answers side by side;
 * a row's menu records a finding or marks the address as allowed.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import type { AccessAccount, AccessCell, AccessCheck, AccessRow } from '@/api/accessTypes'
import { maskUrl } from '@/utils/secrets'
import { alarming, cellOf, groupRows, leaked as didLeak, servedSignedOut, VERDICT_LABEL } from '@/utils/access'

const props = defineProps<{ check: AccessCheck }>()

const emit = defineEmits<{
  cell:     [row: AccessRow, account: AccessAccount]
  finding:  [row: AccessRow, account: AccessAccount | null]
  expected: [row: AccessRow, value: boolean]
}>()

const accounts = computed<AccessAccount[]>(() => props.check.accounts)

const groups = computed(() => groupRows(props.check.rows))

function cell(row: AccessRow, account: AccessAccount): AccessCell {
  return cellOf(row, account.key)
}

function leaked(row: AccessRow, account: AccessAccount): boolean {
  return row.state !== 'public' && row.state !== 'expected' && didLeak(props.check, row, account)
}

function gotFree(row: AccessRow, account: AccessAccount): boolean {
  return row.state === 'open' && account.key === 'signed_out' && servedSignedOut(row)
}

function title(row: AccessRow): string {
  return maskUrl(`${row.method} ${row.path}${row.query ? `?${row.query}` : ''}`)
}
</script>

<template>
  <div class="p-access-matrix">
    <table>
      <thead>
        <tr>
          <th class="p-access-matrix__req">Request</th>
          <th v-for="account in accounts" :key="account.key" :title="account.role ?? undefined">
            <span>{{ account.name }}</span>
            <small v-if="account.role">{{ account.role }}</small>
            <small v-else-if="account.warning === 'got_everything'">may see everything</small>
          </th>
          <th class="p-access-matrix__menu" aria-hidden="true" />
        </tr>
      </thead>

      <tbody v-for="group in groups" :key="group.state">
        <tr class="p-access-matrix__band" :class="{ 'is-alarm': group.state === 'exposed' || group.state === 'open' }">
          <td :colspan="accounts.length + 2">{{ group.label }} <span>{{ group.rows.length }}</span></td>
        </tr>

        <tr v-for="row in group.rows" :key="row.id" :class="{ 'is-alarm': alarming(row) }">
          <td class="p-access-matrix__req">
            <code>{{ title(row) }}</code>
            <small>
              <span class="p-access-matrix__host">{{ row.host }}</span>
              <span v-if="row.change === 'fixed'" class="p-access-matrix__tag is-fixed">fixed</span>
              <span v-else-if="row.change === 'new'" class="p-access-matrix__tag is-new">new</span>
              <span v-else-if="row.change === 'still'" class="p-access-matrix__tag">still open</span>
              <span v-if="row.finding_id" class="p-access-matrix__tag is-finding">recorded</span>
              <span v-if="row.note === 'owner_unknown'" class="p-access-matrix__tag" title="Save the account that captured this request to check it">not clear whose it is</span>
              <span v-else-if="row.note === 'no_baseline'" class="p-access-matrix__tag" title="The captured request was refused or failed, so there is no data to compare the accounts with">no answer to compare with</span>
            </small>
          </td>

          <td v-for="account in accounts" :key="account.key" class="p-access-matrix__cell">
            <button
              type="button"
              :class="['p-access-cell', `is-${cell(row, account).verdict}`, { 'is-leak': leaked(row, account) || gotFree(row, account) }]"
              :disabled="cell(row, account).verdict === 'waiting'"
              @click="emit('cell', row, account)"
            >
              {{ VERDICT_LABEL[cell(row, account).verdict] ?? cell(row, account).verdict }}
              <small v-if="cell(row, account).status">{{ cell(row, account).status }}</small>
            </button>
          </td>

          <td class="p-access-matrix__menu">
            <PMoreMenu label="Request actions">
              <DropdownMenuItem v-if="alarming(row) && !row.finding_id" @select="emit('finding', row, null)">Record finding</DropdownMenuItem>
              <DropdownMenuItem v-if="row.finding_id" :disabled="true">Finding recorded</DropdownMenuItem>
              <DropdownMenuItem v-if="row.state !== 'expected'" @select="emit('expected', row, true)">Fine, this is allowed</DropdownMenuItem>
              <DropdownMenuItem v-else @select="emit('expected', row, false)">Undo allowed</DropdownMenuItem>
            </PMoreMenu>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.p-access-matrix {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 4px 16px 24px;
}

.p-access-matrix table {
  width: 100%;
  border-collapse: collapse;
  font-size: var(--t-base);
}

.p-access-matrix th {
  position: sticky;
  top: 0;
  z-index: 1;
  padding: 8px 10px;
  text-align: left;
  font-weight: 500;
  color: var(--fg-subtle);
  background: var(--surface);
  box-shadow: inset 0 -1px 0 var(--line-soft);
  white-space: nowrap;
}

.p-access-matrix th span {
  display: block;
  color: var(--fg);
}

.p-access-matrix th small,
.p-access-matrix__req small {
  color: var(--fg-faint);
  font-weight: 400;
}

.p-access-matrix__req {
  width: 42%;
  min-width: 220px;
  overflow-wrap: anywhere;
}

.p-access-matrix__req code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-access-matrix__req small {
  display: flex;
  gap: 8px;
  align-items: center;
  margin-top: 2px;
}

.p-access-matrix__host {
  color: var(--fg-faint);
}

.p-access-matrix td {
  padding: 7px 10px;
  vertical-align: top;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-access-matrix__band td {
  padding: 14px 10px 6px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
  box-shadow: none;
}

.p-access-matrix__band.is-alarm td {
  color: var(--err);
}

.p-access-matrix__band span {
  color: var(--fg-faint);
}

.p-access-cell {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  white-space: nowrap;
  padding: 3px 8px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  background: var(--surface-2);
}

.p-access-cell:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-access-cell:disabled {
  opacity: 0.45;
}

.p-access-cell small {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-access-cell.is-owner {
  color: var(--fg-subtle);
}

.p-access-cell.is-refused,
.p-access-cell.is-failed {
  color: var(--fg-faint);
}

.p-access-cell.is-leak {
  color: var(--err);
  background: color-mix(in oklab, var(--err) 12%, transparent);
}

.p-access-matrix__menu {
  width: 36px;
  text-align: right;
}

.p-access-matrix__tag {
  padding: 0 5px;
  border-radius: var(--r-full);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  background: var(--surface-3);
}

.p-access-matrix__tag.is-new { color: var(--err); }
.p-access-matrix__tag.is-fixed { color: var(--fg-muted); }
.p-access-matrix__tag.is-finding { color: var(--accent); }
</style>
