<script setup lang="ts">
/**
 * The map of a scan in a window of its own, opened from the scan's Live
 * tab.
 */

import { computed, onBeforeUnmount, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import { realtime } from '@/api/realtime'
import PToastStack from '@/components/organisms/PToastStack.vue'
import PScanMapWindow from '@/components/scans/PScanMapWindow.vue'
import { t } from '@/i18n'
import { useScansStore } from '@/stores/scans'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'

const route = useRoute()
const workspace = useWorkspaceStore()
const scans = useScansStore()
const ui = useUiStore()

const id = Number(route.params.id)
const scan = computed(() => scans.items.find((item) => item.id === id))

watch(() => scans.ready, (ready) => ready && scans.open(id).catch(ui.fail), { immediate: true })

watch(() => scan.value?.target_identifier, (name) => {
  if (name) {
    document.title = `${name} · ${t('scans.live.map')} · Phantom`
  }
}, { immediate: true })

onMounted(async () => {
  realtime.connect()
  await workspace.load()
})

onBeforeUnmount(() => realtime.disconnect())
</script>

<template>
  <main class="p-scan-window">
    <h1 class="sr-only">{{ t('scans.live.map') }}</h1>
    <PScanMapWindow v-if="scan" :scan="scan" />
  </main>
  <PToastStack />
</template>

<style scoped>
.p-scan-window {
  height: 100dvh;
  overflow: hidden;
  background: var(--surface);
}
</style>
