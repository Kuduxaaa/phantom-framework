<script setup lang="ts">
/**
 * Wraps one finding row (the default slot) with its right-click menu
 * (`utils/menus/finding.ts`), shared by the Findings table and a
 * target's findings: open, status, severity, re-test, copy link or URL,
 * attach, delete. Delete turns the row into an in-place confirmation.
 * The slot gets `onKey` for the row: Delete asks, Shift+F10 opens the
 * menu.
 */

import { computed, nextTick, ref } from 'vue'
import { findingsApi } from '@/api/resources'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useFindingsStore, type FindingPatch } from '@/stores/findings'
import type { Finding } from '@/types'
import { enumLabel, findingMenu, type FindingAction } from '@/utils/menus/finding'
import { onMenuKey } from '@/utils/menuKey'

interface Props {
  finding: Finding
  height?: number
}

const props = withDefaults(defineProps<Props>(), {
  height: 44,
})

const emit = defineEmits<{ open: [] }>()

const findings = useFindingsStore()
const menu = useObjectMenu()

const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)
const root = ref<HTMLElement | null>(null)

const items = computed(() => findingMenu(props.finding))

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('button')?.focus())
}

async function patch(change: FindingPatch, message: string): Promise<void> {
  try {
    await findings.update(props.finding.id, change)
    menu.ui.notify(message)
  } catch (error) {
    menu.ui.fail(error)
  }
}

async function remove(): Promise<void> {
  busy.value = true

  try {
    await findings.remove(props.finding.id)
    menu.ui.notify('Finding deleted')
  } catch (error) {
    menu.ui.fail(error)
    confirming.value = false
    refocus()
  } finally {
    busy.value = false
  }
}

function run(action: FindingAction): void {
  const finding = props.finding

  if (action.startsWith('status:')) {
    const status = action.slice(7) as Finding['status']

    void patch({ status }, `Status: ${enumLabel(status)}`)
  } else if (action.startsWith('severity:')) {
    const severity = action.slice(9) as Finding['severity']

    void patch({ severity }, `Severity: ${enumLabel(severity)}`)
  } else if (action === 'open') {
    emit('open')
  } else if (action === 'retest') {
    void retest()
  } else if (action === 'rescan') {
    menu.ui.open('scan', { targetId: finding.target_id })
  } else if (action === 'link') {
    void menu.copyLink('finding', finding.id)
  } else if (action === 'url') {
    void menu.copy(finding.affected_url, 'URL copied')
  } else if (action === 'attach') {
    menu.attach('finding', finding.id, finding.title)
  } else if (action === 'delete') {
    confirming.value = true
  }
}

/**
 * Send the finding's recorded request again and say what came back.
 */
async function retest(): Promise<void> {
  try {
    menu.ui.notify((await findingsApi.retest(props.finding.id)).message)
  } catch (error) {
    menu.ui.fail(error)
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Delete') {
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
    <PRowConfirm v-if="confirming" :message="`Delete ${finding.title} and its evidence?`" :busy="busy" :height="height" @keep="keep" @confirm="remove" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <slot :on-key="onKey" />
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="finding.title" @pick="run" />
    </ContextMenu>
  </div>
</template>
