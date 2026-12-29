<script setup lang="ts">
/**
 * "WebSocket sessions" card: how many messages and how many payload
 * bytes one session records, and how many messages were relayed but not
 * recorded since the backend started. Edited on a draft; the ranges
 * mirror the backend.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PByteInput from './PByteInput.vue'
import PSettingsCard from '../PSettingsCard.vue'
import { useCaptureStore } from '@/stores/capture'
import { DEFAULT_WS_BYTES, DEFAULT_WS_FRAMES, WS_BYTES_RANGE, formatSize, wsLimitsError } from '@/utils/captureLimits'

const TEXT = 'Every message of a session is relayed. Past these limits Phantom keeps counting but stops storing payloads, then stops recording messages.'

const capture = useCaptureStore()

const frames = ref<number>(0)
const bytes = ref<number>(0)

const saved = computed(() => ({ frames: capture.settings?.ws_max_frames ?? DEFAULT_WS_FRAMES, bytes: capture.settings?.ws_max_bytes ?? DEFAULT_WS_BYTES }))
const dirty = computed<boolean>(() => frames.value !== saved.value.frames || bytes.value !== saved.value.bytes)
const error = computed<string | null>(() => wsLimitsError(frames.value, bytes.value))
const isDefault = computed<boolean>(() => saved.value.frames === DEFAULT_WS_FRAMES && saved.value.bytes === DEFAULT_WS_BYTES)
const dropped = computed<number>(() => capture.counters?.ws_dropped_frames ?? 0)

function reset(): void {
  frames.value = saved.value.frames
  bytes.value = saved.value.bytes
}

watch(saved, reset, { immediate: true })

async function save(): Promise<void> {
  await capture.saveCapture({ ws_max_frames: frames.value, ws_max_bytes: bytes.value }, `Sessions record up to ${frames.value.toLocaleString()} messages`)
}

async function restoreDefaults(): Promise<void> {
  await capture.saveCapture({ ws_max_frames: null, ws_max_bytes: null }, 'WebSocket limits back to defaults')
}
</script>

<template>
  <PSettingsCard icon="layers" title="WebSocket sessions" :text="TEXT">
    <template v-if="capture.settings">
      <div class="p-wsset__fields">
        <label>
          <span>Messages per session</span>
          <input v-model.number="frames" type="number" min="1" max="1000000" step="1000" :disabled="capture.saving" aria-label="Messages recorded per session" />
          <small>1 to 1,000,000 · default {{ DEFAULT_WS_FRAMES.toLocaleString() }}</small>
        </label>

        <label>
          <span>Stored payload per session</span>
          <PByteInput v-model="bytes" label="Payload bytes stored per session" :invalid="Boolean(error) && dirty" :disabled="capture.saving" />
          <small>0 to {{ formatSize(WS_BYTES_RANGE.max) }} · default {{ formatSize(DEFAULT_WS_BYTES) }}</small>
        </label>
      </div>

      <p v-if="error && dirty" class="p-wsset__error">{{ error }}</p>

      <div class="p-wsset__foot">
        <span class="p-wsset__live">
          <b>{{ dropped.toLocaleString() }}</b> {{ dropped === 1 ? 'message' : 'messages' }} relayed but not recorded since start
        </span>

        <div class="p-wsset__actions">
          <template v-if="dirty">
            <PButton variant="ghost" :disabled="capture.saving" @click="reset">Discard</PButton>
            <PButton variant="accent" :disabled="capture.saving || Boolean(error)" @click="save">Save</PButton>
          </template>
          <PButton v-else-if="!isDefault" variant="ghost" :disabled="capture.saving" @click="restoreDefaults">Use defaults</PButton>
        </div>
      </div>
    </template>

    <div v-else class="p-wsset__loading" role="status" aria-busy="true" aria-label="Loading"><span class="phantom-skeleton" aria-hidden="true" /></div>
  </PSettingsCard>
</template>

<style scoped>
.p-wsset__fields {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 16px;
}

.p-wsset__fields label {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-wsset__fields span {
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-wsset__fields input {
  height: var(--ctl);
  padding: 0 12px;
  border: 0;
  border-radius: var(--r-3);
  outline: none;
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg);
}

.p-wsset__fields input:focus {
  box-shadow:
    inset 0 0 0 1px var(--focus),
    0 0 0 3px var(--fill-2);
}

.p-wsset__fields small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-wsset__error {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--err);
}

.p-wsset__foot {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 32px;
}

.p-wsset__live {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-wsset__live b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-wsset__actions {
  display: flex;
  gap: 6px;
  margin-left: auto;
}

.p-wsset__loading span {
  display: block;
  height: 80px;
  border-radius: var(--r-3);
}
</style>
