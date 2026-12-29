<script setup lang="ts">
/**
 * Headers or Params mode of the message viewer: a two-column table with
 * masked values (unless secrets are revealed in this view) and a copy
 * button per row that copies what is shown.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import { useUiStore } from '@/stores/ui'
import type { FieldRow } from '@/utils/viewer/fields'

interface Props {
  rows:  FieldRow[]
  label: string
}

defineProps<Props>()

const ui = useUiStore()

const SOURCES: Record<FieldRow['source'], string> = {
  header: '',
  query:  'query',
  form:   'form',
  json:   'json',
}

async function copy(row: FieldRow): Promise<void> {
  try {
    await navigator.clipboard.writeText(row.value)
    ui.notify(`Copied ${row.name}`)
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <div class="p-fields p-message__scroll" role="region" :aria-label="label">
    <p v-if="!rows.length" class="p-fields__empty">Nothing to show.</p>

    <table v-else>
      <tbody>
        <tr v-for="(row, index) in rows" :key="`${row.source}-${row.name}-${index}`">
          <th scope="row">
            {{ row.name }}
            <span v-if="SOURCES[row.source]" class="p-fields__source">{{ SOURCES[row.source] }}</span>
          </th>
          <td :class="{ 'is-masked': row.masked }">{{ row.value }}</td>
          <td class="p-fields__copy">
            <button type="button" :aria-label="`Copy ${row.name}`" title="Copy value" @click="copy(row)">
              <PIcon name="copy" :size="12" />
            </button>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.p-fields {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 8px 10px 14px;
}

.p-fields table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-fields tr {
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-fields tr:hover {
  background: var(--hover);
}

.p-fields th {
  width: 32%;
  max-width: 260px;
  padding: 6px 12px 6px 6px;
  text-align: left;
  vertical-align: top;
  font-weight: 500;
  color: var(--fg-muted);
  word-break: break-all;
}

.p-fields td {
  padding: 6px 6px;
  vertical-align: top;
  color: var(--fg);
  white-space: pre-wrap;
  word-break: break-all;
}

.p-fields td.is-masked {
  color: var(--fg-subtle);
}

.p-fields__source {
  margin-left: 6px;
  padding: 0 5px;
  border-radius: var(--r-1);
  font-size: var(--t-xs);
  color: var(--fg-faint);
  background: var(--surface-3);
}

.p-fields__copy {
  width: 28px;
}

.p-fields__copy button {
  width: 22px;
  height: 22px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  opacity: 0;
  transition: opacity var(--dur-fast) var(--ease);
  position: relative;
}

.p-fields__copy button::after {
  content: '';
  position: absolute;
  inset: -1px -1px;
}

.p-fields tr:hover .p-fields__copy button,
.p-fields__copy button:focus-visible {
  opacity: 1;
}

.p-fields__empty {
  margin: 0;
  padding: 16px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
