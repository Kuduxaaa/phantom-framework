<script setup lang="ts">
/**
 * Scans: the vault's scan history, and the active scan: progress and
 * live log while it runs, what it found and did once it is over. Everything comes from the scans store, which merges the API
 * backfill with realtime events. Each history row has a right-click
 * menu (`PScanRowMenu`).
 */

import { onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import PScanHero from '@/components/scans/PScanHero.vue'
import PScanSchedules from '@/components/scans/PScanSchedules.vue'
import PScanRetention from '@/components/scans/PScanRetention.vue'
import PScanLog from '@/components/scans/PScanLog.vue'
import PScanProgress from '@/components/scans/PScanProgress.vue'
import PScanResult from '@/components/scans/PScanResult.vue'
import PScanRowMenu from '@/components/scans/PScanRowMenu.vue'
import { LIVE, useScanView } from '@/composables/useScanView'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { ScanRecord } from '@/types'
import { shortAge } from '@/utils/shortAge'
import { SCAN_ICON, outcomeText } from '@/utils/scanView'

const scans = useScansStore()
const targets = useTargetsStore()
const ui = useUiStore()

const state = useScanView()

/**
 * The second line of a scan in the history: progress while it runs, else
 * how it ended.
 */
function historySub(item: ScanRecord): string {
  if (item.status === 'RUNNING') {
    const progress = Object.values(scans.progress[item.id] ?? {})
    const done = progress.reduce((sum, stage) => sum + stage.done, 0)
    const total = progress.reduce((sum, stage) => sum + stage.total, 0)

    return total ? `Running, ${Math.round((done / total) * 100)}%` : 'Running'
  }

  return outcomeText(item)
}

function select(id: number): void {
  if (id === scans.activeId && scans.logs[id]) {
    return
  }

  scans.open(id).catch((error: unknown) => ui.fail(error))
}

watch(() => scans.items.length, () => {
  if (scans.activeId === null && scans.items[0]) {
    select(scans.items[0].id)
  }
}, { immediate: true })

onMounted(() => {
  if (scans.activeId !== null && scans.logs[scans.activeId] === undefined) {
    select(scans.activeId)
  }
})

const scheduleVersion = ref<number>(0)

/**
 * A finished scan shows what it found; the log opens on request, and by
 * itself when the scan failed.
 */
const showLog = ref<boolean>(false)

watch(() => [state.scan.value?.id, state.scan.value?.status] as const, ([, status]) => {
  showLog.value = status === 'FAILED'
}, { immediate: true })
</script>

<template>
  <PSecondaryNav title="Scans">
    <template #action>
      <PIconButton tooltip="New scan" @click="ui.open(targets.items.length ? 'scan' : 'target')"><PIcon name="plus" :size="14" /></PIconButton>
    </template>

    <PScanRowMenu v-for="item in scans.items" :key="item.id" v-slot="{ onKey }" :scan="item" :height="44" @open="select(item.id)">
      <PNavRow
        :active="item.id === scans.activeId"
        :label="item.target_identifier || 'Target'"
        :sub="historySub(item)"
        @click="select(item.id)"
        @keydown="onKey"
      >
        <template #leading>
          <PRunningPulse v-if="LIVE.includes(item.status)" :paused="item.status === 'QUEUED'" />
          <PIcon v-else :name="SCAN_ICON[item.status] ?? 'dot'" :size="14" />
        </template>
        <template #trailing>{{ shortAge(item.completed_at ?? item.created_at) }}</template>
      </PNavRow>
    </PScanRowMenu>

    <PScanSchedules :version="scheduleVersion" />

    <PScanRetention v-if="scans.items.length" class="p-scans__retention" />
  </PSecondaryNav>

  <PMainPanel>
    <Transition name="p-scan-swap" mode="out-in">
      <div v-if="state.scan.value" :key="state.scan.value.id" class="p-scan">
        <PScanHero :scan="state.scan.value" :state="state" @scheduled="scheduleVersion += 1" />

        <PScanProgress :scan="state.scan.value" :state="state" />

        <template v-if="state.isFinished.value">
          <PScanResult :scan="state.scan.value" :steps="state.steps.value" />

          <section class="p-scan__log">
            <button type="button" class="p-scan__toggle" :aria-expanded="showLog" @click="showLog = !showLog">
              <PIcon name="chevron-right" :size="12" />
              Log <span>{{ state.lines.value.length }}</span>
            </button>
            <PScanLog v-if="showLog" :lines="state.lines.value" :live="false" :scan-id="state.scan.value.id" />
          </section>
        </template>

        <PScanLog v-else :lines="state.lines.value" :live="state.isLive.value" :scan-id="state.scan.value.id" />
      </div>

      <PEmptyTorii as="h1"
        v-else-if="!scans.loading && !scans.items.length"
        title="No scans yet"
        :hint="targets.items.length
          ? 'Crawl a target and run signatures against what it finds. Output streams here live.'
          : 'Scans run against targets. Add one here to get started.'"
      >
        <template #action>
          <PButton v-if="targets.items.length" variant="accent" @click="ui.open('scan')">
            <template #icon><PIcon name="scan" :size="12" /></template>
            Start a scan
          </PButton>
          <PButton v-else variant="accent" @click="ui.open('target')">
            <template #icon><PIcon name="plus" :size="12" /></template>
            Add a target first
          </PButton>
        </template>
      </PEmptyTorii>

      <PEmptyTorii as="h1" v-else-if="!scans.loading" title="Select a scan" hint="Pick a scan from the history to see its output." />
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-scan {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  gap: 32px;
  overflow: auto;
  padding: 40px 48px 48px;
}

.p-scan > * {
  width: 100%;
  max-width: 860px;
  margin: 0 auto;
}

.p-scan__toggle {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 32px;
  font-size: 14px;
  font-weight: 500;
}

.p-scan__toggle span {
  font-weight: 400;
  color: var(--fg-faint);
}

.p-scan__toggle svg {
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

.p-scan__toggle[aria-expanded='true'] svg {
  transform: rotate(90deg);
}

.p-scan-swap-enter-active,
.p-scan-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur-slow) var(--ease-out);
}

.p-scan-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-scan-swap-leave-to {
  opacity: 0;
}

@media (max-width: 639.98px) {
  .p-scan {
    padding-left: 14px;
    padding-right: 14px;
  }
}
</style>
