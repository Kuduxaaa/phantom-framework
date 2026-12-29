<script setup lang="ts">
/**
 * "What gets recorded" card: in-scope only, the static-asset preset (with
 * what it covers), capture rules, and live counters of what was relayed
 * but not recorded. Traffic is never changed by these settings. Switches
 * save at once; rules save as one list.
 */

import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import PCaptureCounters from './PCaptureCounters.vue'
import PCaptureRules from './PCaptureRules.vue'
import PSettingRow from './PSettingRow.vue'
import PSettingsCard from '../PSettingsCard.vue'
import { useCaptureStore } from '@/stores/capture'

const TEXT = 'Choose which exchanges are kept in history. Everything is still relayed to the browser; skipped traffic is only counted.'
const POLL_MS = 5000

const capture = useCaptureStore()

const showPreset = ref<boolean>(false)

let timer: number | undefined

const inScopeOnly = computed<boolean>({
  get: () => capture.settings?.in_scope_only ?? false,
  set: (value) => void capture.saveCapture({ in_scope_only: value }, value ? 'Recording in-scope hosts only' : 'Recording every host'),
})

const excludeStatic = computed<boolean>({
  get: () => capture.settings?.exclude_static ?? false,
  set: (value) => void capture.saveCapture({ exclude_static: value }, value ? 'Static assets are skipped' : 'Static assets are recorded'),
})

const preset = computed(() => capture.settings?.static_preset)

onMounted(() => {
  timer = window.setInterval(() => void capture.refreshCounters(), POLL_MS)
})

onBeforeUnmount(() => window.clearInterval(timer))
</script>

<template>
  <PSettingsCard icon="filter" title="What gets recorded" :text="TEXT">
    <template v-if="capture.settings">
      <PCaptureCounters :counters="capture.counters" />

      <PSettingRow
        v-model="inScopeOnly"
        title="In-scope hosts only"
        text="Skip hosts outside your scope. Intercepted and replayed requests are always recorded."
        :disabled="capture.saving"
      />

      <PSettingRow
        v-model="excludeStatic"
        title="Skip static assets"
        text="Images, fonts, style sheets, audio and video."
        :disabled="capture.saving"
      >
        <button type="button" class="p-recording__more" :aria-expanded="showPreset" @click="showPreset = !showPreset">
          {{ showPreset ? 'Hide what it covers' : 'What it covers' }}
        </button>

        <Transition name="p-recording__reveal">
          <div v-if="showPreset && preset" class="p-recording__preset">
            <div>
              <span>Extensions</span>
              <code>{{ preset.extensions.join(' ') }}</code>
            </div>
            <div>
              <span>Media types</span>
              <code>{{ [...preset.mime_prefixes.map((prefix) => `${prefix}*`), ...preset.mime_types].join(' ') }}</code>
            </div>
          </div>
        </Transition>
      </PSettingRow>

      <PCaptureRules />
    </template>

    <div v-else-if="capture.loadError" class="p-recording__error">
      Could not load the capture settings: {{ capture.loadError }}
      <button type="button" @click="capture.load()">Retry</button>
    </div>

    <div v-else class="p-recording__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
      <span class="phantom-skeleton" aria-hidden="true" />
    </div>
  </PSettingsCard>
</template>

<style scoped>
.p-recording__more {
  align-self: flex-start;
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease);
}

.p-recording__more:hover {
  color: var(--fg);
}

.p-recording__preset {
  display: grid;
  gap: 8px;
}

.p-recording__preset div {
  display: grid;
  grid-template-columns: 92px minmax(0, 1fr);
  gap: 10px;
  font-size: var(--t-sm);
}

.p-recording__preset span {
  color: var(--fg-faint);
}

.p-recording__preset code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.6;
  color: var(--fg-muted);
}

.p-recording__error {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: var(--t-base);
  color: var(--err);
}

.p-recording__error button {
  font-weight: 500;
  color: var(--fg);
}

.p-recording__loading {
  display: grid;
  gap: 10px;
}

.p-recording__loading span {
  height: 52px;
  border-radius: var(--r-3);
}

.p-recording__reveal-enter-active,
.p-recording__reveal-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-recording__reveal-enter-from,
.p-recording__reveal-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
</style>
