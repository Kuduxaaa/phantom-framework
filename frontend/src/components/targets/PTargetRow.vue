<script setup lang="ts">
/**
 * One target in the table of targets: type, identifier, risk, its open
 * findings as a bar measured against the target that has most, scans, and
 * when it was last scanned. Click opens it; right click (or
 * Shift+F10) opens its menu (`utils/menus/target.ts`); Delete asks to
 * delete it in the row.
 */

import { computed, nextTick, ref } from 'vue'
import PRiskMeter from '@/components/atoms/PRiskMeter.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import PTargetTypeGlyph from '@/components/molecules/PTargetTypeGlyph.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { targetAbout, useTargetDetail } from '@/composables/useTargetDetail'
import { useTargetPort } from '@/composables/useTargetPort'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useTargetsStore } from '@/stores/targets'
import type { Target } from '@/types'
import { targetMenu, type TargetAction } from '@/utils/menus/target'
import { severityMix } from '@/utils/findingGroups'
import { isOpenFinding } from '@/utils/findingView'
import { fmtRel } from '@/utils/time'

interface Props {
  target: Target
  most:   number
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [id: number] }>()

const targets = useTargetsStore()
const menu = useObjectMenu()
const port = useTargetPort(computed(() => props.target))
const detail = useTargetDetail(computed(() => props.target))

const about = computed<string>(() => targetAbout(props.target, detail.sites.value))

const open = computed(() => detail.targetFindings.value.filter(isOpenFinding))

const mix = computed(() => severityMix(open.value))
const counts = computed<string>(() => mix.value.map((part) => `${part.count} ${part.severity.toLowerCase()}`).join(', '))

const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)
const root = ref<HTMLElement | null>(null)

const items = computed(() => targetMenu(props.target, {
  scanned:  detail.targetScans.value.length > 0,
  openable: detail.openUrl.value !== null,
}))

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('.p-trow')?.focus())
}

async function setStatus(status: 'ACTIVE' | 'ARCHIVED'): Promise<void> {
  try {
    await targets.update(props.target.id, { status })
    menu.ui.notify(status === 'ARCHIVED' ? `Archived ${props.target.identifier}` : `Restored ${props.target.identifier}`)
  } catch (error) {
    menu.ui.fail(error)
  }
}

async function remove(): Promise<void> {
  const identifier = props.target.identifier

  busy.value = true

  try {
    await targets.remove(props.target.id)
    menu.ui.notify(`Target ${identifier} deleted`)
  } catch (error) {
    menu.ui.fail(error)
    confirming.value = false
    refocus()
  } finally {
    busy.value = false
  }
}

function run(action: TargetAction): void {
  const target = props.target

  switch (action) {
    case 'open':    emit('open', target.id); break
    case 'scan':    detail.runScan(); break
    case 'rescan':  detail.rescan(); break
    case 'browse':  detail.openInBrowser(); break
    case 'copy':    void menu.copy(target.identifier, 'Identifier copied'); break
    case 'link':    void menu.copyLink('target', target.id); break
    case 'attach':  menu.attach('target', target.id, target.identifier); break
    case 'archive': void setStatus('ARCHIVED'); break
    case 'restore': void setStatus('ACTIVE'); break
    case 'delete':  confirming.value = true; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Delete' && !confirming.value) {
    event.preventDefault()
    confirming.value = true
  }
}

function keep(): void {
  confirming.value = false
  refocus()
}
</script>

<template>
  <div ref="root">
    <PRowConfirm v-if="confirming" :message="`Delete ${target.identifier} with its scans and findings?`" :busy="busy" @keep="keep" @confirm="remove" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <button type="button" class="p-trow" :class="{ 'is-archived': target.status === 'ARCHIVED' }" @click="emit('open', target.id)" @keydown="onKey">
          <span class="p-trow__name">
            <PTargetTypeGlyph :type="target.target_type" />
            <span>
              <strong class="p-wire">{{ target.identifier }}<template v-if="port.only.value">:{{ port.only.value }}</template><span v-else-if="port.every.value" class="p-any-port">any port</span></strong>
              <small v-if="about" :title="about">{{ about }}</small>
            </span>
          </span>
          <span class="is-risk"><PRiskMeter v-if="detail.targetScans.value.length || open.length" :findings="open" /><template v-else>Not tested</template></span>
          <span v-if="open.length" class="p-trow__open" :title="counts">
            <span class="p-trow__track" aria-hidden="true">
              <span class="p-grow" :style="{ width: `${(open.length / most) * 100}%` }">
                <i v-for="part in mix" :key="part.severity" :style="{ flexGrow: part.count, background: `var(--sev-${part.severity.toLowerCase()}-fill)` }" />
              </span>
            </span>
            <b>{{ open.length }}</b>
            <span class="sr-only">: {{ counts }}</span>
          </span>
          <span v-else>None open</span>
          <span class="is-scans">{{ detail.targetScans.value.length }}</span>
          <span class="is-last">{{ target.last_scanned_at ? fmtRel(target.last_scanned_at) : 'Never' }}</span>
        </button>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="target.identifier" mono @pick="run" />
    </ContextMenu>
  </div>
</template>

<style scoped>
.p-trow {
  width: 100%;
  min-height: 48px;
  border-top: 1px solid var(--line-soft);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-trow:hover {
  background: var(--hover);
}

.p-trow__name {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.p-trow__name > span {
  display: grid;
  gap: 2px;
  min-width: 0;
}

.p-trow__name :is(strong, small) {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-trow__name strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-trow__name small {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-trow__open {
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-trow__open b {
  min-width: 28px;
  margin-right: var(--open-end, 0);
  font-weight: 500;
  text-align: right;
  color: var(--fg);
}

.p-trow__track {
  flex: 1;
  min-width: 72px;
  height: 4px;
}

.p-trow__track > span {
  display: flex;
  gap: 2px;
  min-width: 24px;
  height: 100%;
}

.p-trow__track i {
  flex: 1 1 0;
  min-width: 3px;
  border-radius: 2px;
}

.is-archived {
  opacity: 0.6;
}
</style>
