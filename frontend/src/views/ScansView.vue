<script setup lang="ts">
/**
 * Scans: the workspace's run history with its schedules, and at `/scans/:id`
 * one scan (`PScanPage`). Everything comes from the scans store, which
 * merges the API backfill with realtime events.
 */

import { computed, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PScanLatest from '@/components/scans/PScanLatest.vue'
import PScanPage from '@/components/scans/PScanPage.vue'
import PScanRetention from '@/components/scans/PScanRetention.vue'
import PScanSchedules from '@/components/scans/PScanSchedules.vue'
import PScanTable from '@/components/scans/PScanTable.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { useScanView } from '@/composables/useScanView'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import { t, tn } from '@/i18n'

const scans = useScansStore()
const ui = useUiStore()

const { id, open } = useRouteObject('/scans', {
  exists: (scanId) => scans.items.some((item) => item.id === scanId),
  ready:  () => scans.ready,
})

const state = useScanView()

watch(id, (next) => {
  if (next !== null) {
    scans.open(next).catch(ui.fail)
  }
}, { immediate: true })

const hint = computed<string>(() => (scans.running.length ? t('scans.runsNow', { count: scans.running.length }) : tn('scans.runs', scans.items.length)))

/**
 * Nothing to show yet. The empty page stands outside the transition, which
 * would otherwise wait for it to leave before it shows the scan.
 */
const loading = computed<boolean>(() => (id.value !== null ? state.scan.value?.id !== id.value : !scans.ready && !scans.items.length))

/**
 * The scan the page opens with: the one that runs, or else the newest.
 */
const latest = computed(() => scans.running[0] ?? scans.items[0])
const earlier = computed(() => scans.items.filter((item) => item.id !== latest.value?.id))
</script>

<template>
  <PMainPanel>
    <div v-if="loading" class="p-page" role="status" aria-busy="true" aria-label="Loading" />

    <PEmptyTorii
      v-else-if="id === null && !scans.items.length"
      as="h1"
      :title="t('scans.page.emptyTitle')"
      :hint="t('scans.page.emptyHint')"
    >
      <template #action>
        <PButton variant="accent" @click="ui.open('scan')">
          <template #icon><PIcon name="scan" :size="12" /></template>
          {{ t('scans.page.start') }}
        </PButton>
      </template>
    </PEmptyTorii>

    <Transition name="p-scan-swap" mode="out-in">
      <PScanPage v-if="id !== null && state.scan.value?.id === id" :key="id" :scan="state.scan.value" :state="state" />

      <div v-else-if="id === null && scans.items.length" key="list" class="p-page">
        <div class="p-page__body">
          <PPageHead :title="t('scans.page.title')" :hint="hint">
            <PButton variant="primary" @click="ui.open('scan')">
              <template #icon><PIcon name="plus" :size="12" /></template>
              {{ t('scans.page.newScan') }}
            </PButton>
          </PPageHead>

          <PScanLatest v-if="latest" :key="latest.id" :scan="latest" @open="open" />
          <PScanSchedules />

          <section class="p-scans__earlier">
            <header>
              <h2 v-if="earlier.length">{{ t('scans.page.earlier') }}</h2>
              <PScanRetention />
            </header>
            <PScanTable v-if="earlier.length" :scans="earlier" @open="open" />
          </section>
        </div>
      </div>
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-scans__earlier {
  margin-top: 28px;
}

.p-scans__earlier header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 6px;
}

.p-scans__earlier header > :last-child {
  margin-right: -6px;
}

.p-scans__earlier h2 {
  margin: 0;
  font-size: var(--t-md);
  font-weight: 500;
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
</style>
