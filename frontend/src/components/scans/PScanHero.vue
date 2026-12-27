<script setup lang="ts">
/**
 * Top of a scan in one line: the way back, the address, how it stands and
 * how long it took, with another session, pause or resume, cancel, run again with the same
 * settings, and in the ⋯ menu repeat, diagnostics download, delete
 * (confirmed in place, findings are kept) and a link to the findings.
 */

import { computed } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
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
import { formatDuration, scanOrigin } from '@/utils/scanView'

interface Props {
  scan:     ScanRecord
  state:    ScanViewState
  limited?: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ session: [] }>()

const router = useRouter()
const workspace = useWorkspaceStore()
const ui = useUiStore()

/**
 * The address in two parts, so the scheme can stand back.
 */
const address = computed<string[]>(() => {
  const [, scheme = '', rest = ''] = scanOrigin(props.scan).match(/^(https?:\/\/)?(.*)$/) ?? []

  return [scheme, rest || `#${props.scan.id}`]
})

const timing = computed<string>(() => (props.state.isLive.value && props.scan.started_at ? t('scans.page.runningFor', { timing: props.state.timing.value }) : props.state.timing.value))
const took = computed<string>(() => (props.state.isFinished.value && props.scan.duration_seconds !== null ? t('scans.page.took', { time: formatDuration(props.scan.duration_seconds) }) : ''))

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
    <RouterLink to="/scans" class="p-scan-hero__back" :aria-label="t('scans.page.back')" :title="t('scans.page.back')"><PIcon name="chevron-left" :size="16" /></RouterLink>

    <div class="p-scan-hero__text">
      <h1><span>{{ address[0] }}</span>{{ address[1] }}</h1>
      <p :title="`#${scan.id} · ${scan.url}`">
        <i :class="limited ? 'is-limited' : `is-${scan.status.toLowerCase()}`" />
        <span>{{ timing }}</span>
        <span v-if="took">{{ took }}</span>
      </p>
    </div>

    <Transition name="p-scan-hero-swap" mode="out-in">
      <div v-if="state.confirmingDelete.value" key="confirm" class="p-scan-hero__actions">
        <span class="p-scan-hero__confirm">{{ t('scans.page.removeAsk') }}</span>
        <PButton variant="ghost" :disabled="state.busy.value" @click="state.confirmingDelete.value = false">{{ t('scans.page.keep') }}</PButton>
        <button type="button" class="p-scan-hero__danger" :disabled="state.busy.value" @click="state.remove">{{ t('scans.page.removeNow') }}</button>
      </div>

      <div v-else key="actions" class="p-scan-hero__actions">
        <PButton v-if="(scan.status === 'RUNNING' || state.isPaused.value) && !state.isStopping.value && !scan.environment_id" variant="ghost" @click="emit('session')">{{ t('scans.session.change') }}</PButton>
        <PButton v-if="scan.status === 'RUNNING' && !state.isStopping.value" variant="ghost" :disabled="state.busy.value" @click="state.pause">
          <template #icon><PIcon name="pause" :size="12" /></template>
          {{ t('scans.page.pause') }}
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
        <PButton v-if="state.isPaused.value" variant="primary" :disabled="state.busy.value" @click="state.resume">
          <template #icon><PIcon name="play" :size="12" /></template>
          {{ t('scans.page.resume') }}
        </PButton>
        <PButton v-if="state.isFinished.value" variant="secondary" :disabled="state.busy.value" @click="state.rerun">
          <template #icon><PIcon name="refresh" :size="13" /></template>
          {{ t('scans.page.again') }}
        </PButton>
      </div>
    </Transition>
  </header>
</template>

<style scoped src="./scan-hero.css"></style>
