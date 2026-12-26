<script setup lang="ts">
/**
 * Wraps one scan row (the default slot) with its right-click menu
 * (`utils/menus/scan.ts`), shared by the Scans sidebar and a target's
 * scans: open, cancel, run again, show the target, copy link, attach,
 * delete once finished. Delete turns the row into an in-place
 * confirmation. The slot gets `onKey` for the row: Delete asks,
 * Shift+F10 opens the menu.
 */

import { computed, nextTick, ref } from 'vue'
import { useRouter } from 'vue-router'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useScanRerun } from '@/composables/useScanRerun'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import type { ScanRecord } from '@/types'
import { scanFinished, scanMenu, type ScanAction } from '@/utils/menus/scan'
import { onMenuKey } from '@/utils/menuKey'
import { scanOrigin } from '@/utils/scanView'

interface Props {
  scan:      ScanRecord
  inTarget?: boolean
  height?:   number
}

const props = withDefaults(defineProps<Props>(), {
  inTarget: false,
  height:   40,
})

const emit = defineEmits<{ open: [] }>()

const scans = useScansStore()
const targets = useTargetsStore()
const router = useRouter()
const menu = useObjectMenu()
const again = useScanRerun()

const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)
const root = ref<HTMLElement | null>(null)

const items = computed(() => scanMenu(props.scan, { inTarget: props.inTarget }))
const label = computed<string>(() => `${scanOrigin(props.scan) || 'Scan'} · #${props.scan.id}`)

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('button')?.focus())
}

async function act(action: () => Promise<void>, message?: string): Promise<boolean> {
  try {
    await action()

    if (message) {
      menu.ui.notify(message)
    }

    return true
  } catch (error) {
    menu.ui.fail(error)

    return false
  }
}

async function remove(): Promise<void> {
  busy.value = true

  if (!(await act(() => scans.remove(props.scan.id), 'Scan deleted · its findings were kept'))) {
    confirming.value = false
    refocus()
  }

  busy.value = false
}

function showTarget(): void {
  void router.push(`/targets/${props.scan.target_id}`)
}

function run(action: ScanAction): void {
  const scan = props.scan

  switch (action) {
    case 'open':   emit('open'); break
    case 'pause':  void act(() => scans.setPaused(scan.id, true), 'Scan paused'); break
    case 'resume': void act(() => scans.setPaused(scan.id, false), 'Scan resumed'); break
    case 'cancel': void act(() => scans.cancel(scan.id), 'Cancelling scan'); break
    case 'rerun':  void act(() => again.rerun(scan)); break
    case 'again':  menu.ui.open('scan', { targetId: scan.target_id, url: scan.url, engines: [...scan.engines] }); break
    case 'target': showTarget(); break
    case 'link':   void menu.copyLink('scan', scan.id); break
    case 'attach': menu.attach('scan', scan.id, label.value); break
    case 'delete': confirming.value = true; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Delete' && scanFinished(props.scan.status)) {
    event.preventDefault()
    confirming.value = true
  } else {
    onMenuKey(event)
  }
}

function keep(): void {
  confirming.value = false
  refocus()
}
</script>

<template>
  <div ref="root">
    <PRowConfirm v-if="confirming" :message="`Delete scan #${scan.id}? Its findings are kept.`" :busy="busy" :height="height" @keep="keep" @confirm="remove" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <slot :on-key="onKey" />
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="label" @pick="run" />
    </ContextMenu>
  </div>
</template>
