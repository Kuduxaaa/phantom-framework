<script setup lang="ts">
/**
 * The live view of the research browser in a window of its own, opened
 * from the Browser page. When the browser has a window on the screen, this
 * one takes the same proportions, so the page fills it.
 */

import { onBeforeUnmount, onMounted, watch } from 'vue'
import { useRoute } from 'vue-router'
import { realtime } from '@/api/realtime'
import PBrowserWindow from '@/components/browser/PBrowserWindow.vue'
import PToastStack from '@/components/organisms/PToastStack.vue'
import { TooltipProvider } from '@/components/ui/tooltip'
import { useBrowserDriveStore } from '@/stores/browserDrive'
import { useWorkspaceStore } from '@/stores/workspace'

const route = useRoute()
const workspace = useWorkspaceStore()
const drive = useBrowserDriveStore()

const asked = String(route.params.session ?? '')

watch(() => drive.drive.sessions.length, () => {
  if (asked && drive.chosen === 'main' && drive.drive.sessions.some((seat) => seat.name === asked)) {
    drive.chosen = asked
  }
}, { once: true })

const shaped = new Set<string>()

interface Size {
  width:  number
  height: number
}

/**
 * Give this window the page's proportions, once for each session: the
 * user may size it freely afterwards.
 */
function follow(page: Size, room: Size): void {
  if (!drive.drive.windowed || !window.opener || shaped.has(drive.chosen) || !page.height || !room.height) {
    return
  }

  shaped.add(drive.chosen)

  const chrome = { width: window.outerWidth - room.width, height: window.outerHeight - room.height }
  const most = { width: screen.availWidth * 0.9 - chrome.width, height: screen.availHeight * 0.9 - chrome.height }
  const ratio = page.width / page.height
  const width = Math.min(most.width, most.height * ratio, Math.sqrt(room.width * room.height * ratio))

  window.resizeTo(Math.round(width + chrome.width), Math.round(width / ratio + chrome.height))
}

onMounted(async () => {
  realtime.connect()
  await workspace.load()
})

onBeforeUnmount(() => realtime.disconnect())
</script>

<template>
  <TooltipProvider>
    <main class="p-blive">
      <h1 class="sr-only">Live view</h1>
      <PBrowserWindow v-if="drive.drive.running" @shape="follow" />
      <div v-else-if="drive.ready" class="p-blive__closed"><strong>The browser is closed</strong><span>Open it from the Browser page and this window catches up.</span></div>
    </main>
    <PToastStack />
  </TooltipProvider>
</template>

<style scoped>
.p-blive {
  height: 100dvh;
  background: var(--surface);
}

.p-blive__closed {
  height: 100%;
  display: grid;
  place-content: center;
  justify-items: center;
  gap: 4px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-blive__closed strong {
  font-size: var(--t-lg);
  font-weight: 500;
  color: var(--fg);
}
</style>
