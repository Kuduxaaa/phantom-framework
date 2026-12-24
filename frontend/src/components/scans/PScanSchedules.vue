<script setup lang="ts">
/**
 * Scheduled scans of the vault, over the run history: each with its
 * interval, when it runs next, and how the last run went (started, or
 * refused with the reason, or skipped while the previous scan ran). Each
 * run is checked like a new scan when it is due. Right click (or
 * Shift+F10) to run now, pause or resume, or delete; deleting keeps the
 * scans it started. New schedules come from a finished scan (Repeat).
 */

import { onMounted, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { scansApi } from '@/api/resources'
import type { ScanSchedule } from '@/api/types'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { scheduleMenu, type ScheduleAction } from '@/utils/menus/scan'
import { onMenuKey } from '@/utils/menuKey'
import { fmtRel } from '@/utils/time'

const scans = useScansStore()
const ui = useUiStore()
const vaults = useVaultsStore()

const rows = ref<ScanSchedule[]>([])

async function load(): Promise<void> {
  rows.value = vaults.activeId === null ? [] : await scansApi.schedules(vaults.activeId).catch(() => [])
}

onMounted(load)
watch(() => [vaults.activeId, scans.items.length], () => void load())

function line(row: ScanSchedule): string {
  const next = row.enabled ? (row.next_run_at ? `next ${fmtRel(new Date(row.next_run_at))}` : '') : 'paused'
  const last = row.last_outcome === 'refused' ? ' · last run refused' : row.last_outcome === 'skipped' ? ' · last run skipped' : ''

  return `every ${row.every_hours} h · ${next}${last}`
}

async function run(action: ScheduleAction, row: ScanSchedule): Promise<void> {
  const vaultId = vaults.activeId

  if (vaultId === null) return

  try {
    if (action === 'run') {
      const ran = await scansApi.runSchedule(vaultId, row.id)

      ui.notify(ran.last_outcome === 'started' ? `Scan #${ran.last_scan_id} started` : `Not started: ${ran.last_message ?? ran.last_outcome}`)
      await scans.load()
    } else if (action === 'pause' || action === 'resume') {
      await scansApi.updateSchedule(vaultId, row.id, { enabled: action === 'resume' })
    } else {
      await scansApi.deleteSchedule(vaultId, row.id)
      ui.notify('Schedule deleted; its scans stay')
    }

    await load()
  } catch (failure) {
    ui.fail(failure)
  }
}
</script>

<template>
  <section v-if="rows.length" class="p-schedules" aria-label="Scheduled scans">
    <h3>Scheduled</h3>
    <ul>
      <li v-for="row in rows" :key="row.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-schedules__row" :class="{ 'is-paused': !row.enabled }" tabindex="0" :title="row.last_message ?? undefined" @keydown="onMenuKey">
              <PIcon name="clock" :size="12" />
              <span>
                <strong>{{ row.name }}</strong>
                <small :class="{ 'is-refused': row.last_outcome === 'refused' }">{{ line(row) }}</small>
              </span>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="scheduleMenu(row.enabled)" :label="row.name" @pick="(action: ScheduleAction) => run(action, row)" />
        </ContextMenu>
      </li>
    </ul>
  </section>
</template>

<style scoped>
.p-schedules h3 {
  margin: 0 0 8px;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-schedules ul {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-schedules__row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border: 1px solid var(--line-soft);
  border-radius: var(--r-3);
  color: var(--fg-muted);
}

.p-schedules__row svg {
  margin-top: 3px;
}

.p-schedules__row:hover,
.p-schedules__row[data-state='open'] {
  background: var(--hover);
}

.p-schedules__row.is-paused {
  opacity: 0.6;
}

.p-schedules__row span {
  display: grid;
  gap: 2px;
  min-width: 0;
}

.p-schedules__row strong {
  overflow: hidden;
  font-size: 13.5px;
  font-weight: 500;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-schedules__row small {
  font-size: 12px;
}

.p-schedules__row small.is-refused {
  color: var(--err);
}
</style>
