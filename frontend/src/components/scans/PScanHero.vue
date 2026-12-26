<script setup lang="ts">
/**
 * Top of a scan: the target, how it stands and what it covered, with pause or
 * resume, cancel, run again with the same settings, repeat, diagnostics download, delete (confirmed in place, findings are
 * kept) and a link to the findings.
 */

import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { API_BASE } from '@/api/http'
import { t, tn } from '@/i18n'
import { useWorkspaceStore } from '@/stores/workspace'
import { useUiStore } from '@/stores/ui'
import { scansApi } from '@/api/resources'
import { DropdownMenuItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger } from '@/components/ui/dropdown-menu'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import type { ScanViewState } from '@/composables/useScanView'
import type { ScanRecord } from '@/types'
import { type ScanFact, scanOrigin } from '@/utils/scanView'

interface Props {
  scan:  ScanRecord
  facts: ScanFact[]
  state: ScanViewState
}

const props = defineProps<Props>()

const router = useRouter()
const workspace = useWorkspaceStore()
const ui = useUiStore()

const timing = computed<string>(() => (props.state.isLive.value && props.scan.started_at ? t('scans.page.runningFor', { timing: props.state.timing.value }) : props.state.timing.value))

const INTERVALS = [6, 12, 24, 72, 168]

/**
 * Repeat this scan every `hours`; each run is checked when it is due.
 */
async function repeat(hours: number): Promise<void> {
  if (!workspace.ready) return

  try {
    const { url: _url, ...config } = props.scan.config

    await scansApi.createSchedule({ target_id: props.scan.target_id, url: props.scan.url, config, every_hours: hours })
    ui.notify(t('scans.page.repeating', { hours }))
  } catch (failure) {
    ui.fail(failure)
  }
}

function diagnosticsUrl(scanId: number): string {
  const path = `${API_BASE}/scans/${scanId}/diagnostics`

  return path
}
</script>

<template>
  <header class="p-scan-hero">
    <div class="p-scan-hero__text">
      <h1>{{ scanOrigin(scan) || 'Scan' }}</h1>
      <p :title="`Scan #${scan.id} · ${scan.url}`"><i :class="facts.some((fact) => fact.warn) ? 'is-limited' : `is-${scan.status.toLowerCase()}`" /><span>{{ timing }}</span><span v-for="fact in facts" :key="fact.text" :class="{ 'is-warn': fact.warn }" :title="fact.hint">{{ fact.text }}</span></p>
    </div>

    <Transition name="p-scan-hero-swap" mode="out-in">
      <div v-if="state.confirmingDelete.value" key="confirm" class="p-scan-hero__actions">
        <span class="p-scan-hero__confirm">{{ t('scans.page.removeAsk') }}</span>
        <PButton variant="ghost" :disabled="state.busy.value" @click="state.confirmingDelete.value = false">{{ t('scans.page.keep') }}</PButton>
        <button type="button" class="p-scan-hero__danger" :disabled="state.busy.value" @click="state.remove">{{ t('scans.page.removeNow') }}</button>
      </div>

      <div v-else key="actions" class="p-scan-hero__actions">
        <PButton v-if="state.scan.value?.status === 'RUNNING' && !state.isStopping.value" variant="ghost" :disabled="state.busy.value" @click="state.pause">
          <template #icon><PIcon name="pause" :size="12" /></template>
          {{ t('scans.page.pause') }}
        </PButton>
        <PButton v-if="state.isPaused.value" variant="primary" :disabled="state.busy.value" @click="state.resume">
          <template #icon><PIcon name="play" :size="12" /></template>
          {{ t('scans.page.resume') }}
        </PButton>
        <PButton v-if="(state.isLive.value || state.isPaused.value) && !state.isStopping.value" variant="ghost" :disabled="state.busy.value" @click="state.cancel">
          <template #icon><PIcon name="stop" :size="12" /></template>
          {{ t('scans.page.cancel') }}
        </PButton>
        <PMoreMenu>
          <DropdownMenuItem @select="router.push('/findings')">{{ t('scans.page.openFindings') }}</DropdownMenuItem>
          <template v-if="state.isFinished.value">
            <DropdownMenuSub>
              <DropdownMenuSubTrigger>{{ t('scans.page.repeat') }}</DropdownMenuSubTrigger>
              <DropdownMenuSubContent>
                <DropdownMenuItem v-for="hours in INTERVALS" :key="hours" @select="repeat(hours)">{{ hours < 24 ? tn('scans.page.hours', hours) : tn('scans.page.days', hours / 24) }}</DropdownMenuItem>
              </DropdownMenuSubContent>
            </DropdownMenuSub>
            <DropdownMenuItem as="a" :href="diagnosticsUrl(scan.id)" download>{{ t('scans.page.diagnostics') }}</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem @select="state.confirmingDelete.value = true">{{ t('scans.page.remove') }}</DropdownMenuItem>
          </template>
        </PMoreMenu>
        <PButton v-if="state.isFinished.value" variant="secondary" :disabled="state.busy.value" @click="state.rerun">
          <template #icon><PIcon name="refresh" :size="13" /></template>
          {{ t('scans.page.again') }}
        </PButton>
      </div>
    </Transition>
  </header>
</template>

<style scoped>
.p-scan-hero {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
  flex-wrap: wrap;
}

.p-scan-hero__text {
  min-width: 0;
}

.p-scan-hero h1 {
  margin: 0;
  overflow-wrap: anywhere;
  font-size: 24px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
}

.p-scan-hero p {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 2px 8px;
  margin: 4px 0 0;
  font-size: 14px;
  font-variant-numeric: tabular-nums;
  color: var(--fg-subtle);
}

.p-scan-hero p span + span::before {
  content: '·';
  margin-right: 8px;
  color: var(--fg-faint);
}

.p-scan-hero p .is-warn {
  color: var(--warn);
}

.p-scan-hero p i {
  width: 7px;
  height: 7px;
  flex-shrink: 0;
  border-radius: 50%;
  background: var(--fg-faint);
}

.p-scan-hero p i:is(.is-completed, .is-running) {
  background: var(--ok);
}

.p-scan-hero p i.is-failed {
  background: var(--err);
}

.p-scan-hero p i.is-limited {
  background: var(--warn);
}

.p-scan-hero__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-scan-hero__confirm {
  font-size: 12px;
  color: var(--fg-subtle);
}

.p-scan-hero__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
}

.p-scan-hero-swap-enter-active,
.p-scan-hero-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-scan-hero-swap-enter-from,
.p-scan-hero-swap-leave-to {
  opacity: 0;
  transform: translateX(6px);
}

@container (max-width: 480px) {
  .p-scan-hero {
    gap: 14px;
  }

  .p-scan-hero h1 {
    font-size: 21px;
  }

  .p-scan-hero__actions {
    width: 100%;
    flex-direction: row-reverse;
    justify-content: flex-end;
  }

  .p-scan-hero__actions:has(.p-scan-hero__confirm) {
    flex-flow: row wrap;
  }
}
</style>
