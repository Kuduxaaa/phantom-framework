<script setup lang="ts">
/**
 * Proxy & TLS in Settings: getting a browser connected, where the proxy listens,
 * the interception CA certificate, how upstream certificates are
 * verified, an upstream proxy for research traffic, match and replace rules that rewrite traffic, what gets
 * recorded, memory limits for captured bodies, and storage and
 * retention of the history.
 *
 * The listening interface and port are saved on the backend, which
 * restarts a running listener on the new address (and keeps the old one if
 * the new address cannot be bound). Unsaved changes raise a save bar from
 * the bottom. In a Docker deployment the bind address is fixed by the
 * container and the listener card is read-only. Only the CA's public
 * certificate is exported; the private key never leaves the backend.
 * The Settings page sets the column's width and padding to its own.
 */

import { onMounted, watch } from 'vue'
import PSettingsCa from './PSettingsCa.vue'
import PSettingsConnect from './PSettingsConnect.vue'
import PSettingsListener from './PSettingsListener.vue'
import PSettingsMatchReplace from './PSettingsMatchReplace.vue'
import PSettingsUpstreamProxy from './PSettingsUpstreamProxy.vue'
import PSettingsSaveBar from './PSettingsSaveBar.vue'
import PSettingsUpstreamTls from './PSettingsUpstreamTls.vue'
import PSettingsProtocols from './PSettingsProtocols.vue'
import PSettingsMemory from './capture/PSettingsMemory.vue'
import PSettingsWebSocket from './capture/PSettingsWebSocket.vue'
import PSettingsRecording from './capture/PSettingsRecording.vue'
import PSettingsRetention from './capture/PSettingsRetention.vue'
import { useProxySettingsForm } from '@/composables/useProxySettingsForm'
import { useCaptureStore } from '@/stores/capture'
import { useWorkspaceStore } from '@/stores/workspace'

const { settings, loadError, host, port, saving, portError, dirty, exposedChoice, load, save, discard } = useProxySettingsForm()

const capture = useCaptureStore()
const workspace = useWorkspaceStore()

onMounted(() => void capture.load())

watch(() => workspace.ready, () => void capture.loadStats())
</script>

<template>
  <div class="p-settings">
    <div class="p-settings__column">
      <PSettingsConnect />

      <PSettingsListener
        v-model:host="host"
        v-model:port="port"
        :settings="settings"
        :load-error="loadError"
        :port-error="portError"
        :exposed="exposedChoice"
        @retry="load"
      />

      <PSettingsCa />

      <PSettingsUpstreamTls />

      <PSettingsProtocols />

      <PSettingsUpstreamProxy />

      <PSettingsMatchReplace />

      <PSettingsRecording />

      <PSettingsMemory />

      <PSettingsWebSocket />

      <PSettingsRetention />
    </div>

    <PSettingsSaveBar
      :visible="dirty"
      :host="host"
      :port="port"
      :invalid="Boolean(portError)"
      :saving="saving"
      @save="save"
      @discard="discard"
    />
  </div>
</template>

<style scoped>
.p-settings {
  position: relative;
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  overscroll-behavior: contain;
  scrollbar-gutter: stable both-edges;
}

.p-settings__column {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: var(--proxy-settings-width, 880px);
  margin: 0 auto;
  padding: var(--proxy-settings-pad, 28px 28px 120px);
}

@media (max-width: 639.98px) {
  .p-settings__column {
    gap: 12px;
    padding: var(--proxy-settings-pad-phone, 12px 10px 96px);
  }
}
</style>
