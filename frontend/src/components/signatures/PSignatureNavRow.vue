<script setup lang="ts">
/**
 * One signature in the catalogue: severity dot, name, id and an "Off"
 * mark when disabled. Click opens it; right click (or Shift+F10) opens
 * its menu (`utils/menus/signature.ts`): open, duplicate as custom,
 * enable or disable, copy its id, and delete a custom one (Delete asks
 * in the row too). The severity dot turns into a box that selects the
 * row under the pointer, and on every row while some are selected.
 */

import { computed, nextTick, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { signaturesApi } from '@/api/resources'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useTemplatesStore } from '@/stores/templates'
import type { SignatureTemplate } from '@/types'
import { signatureCopy, signatureMenu, type SignatureAction } from '@/utils/menus/signature'
import { errorsOf } from '@/utils/signatureValidation'
import { selectMode, type SelectMode } from '@/utils/rowSelection'

interface Props {
  template:  SignatureTemplate
  active:    boolean
  selected:  boolean
  selecting: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ select: [id: string]; pick: [pk: number, mode: SelectMode] }>()

/**
 * Catch a Ctrl/Cmd or Shift click before it opens the signature and turn
 * it into a selection instead; a plain click falls through to open.
 */
function onClickCapture(event: MouseEvent): void {
  const mode = selectMode(event)

  if (mode !== 'single') {
    event.preventDefault()
    event.stopPropagation()
    emit('pick', props.template.pk, mode)
  }
}

const templates = useTemplatesStore()
const menu = useObjectMenu()

const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)
const root = ref<HTMLElement | null>(null)

const items = computed(() => signatureMenu(props.template))

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('.p-nav-row')?.focus())
}

async function attempt(action: () => Promise<unknown>, message?: string): Promise<boolean> {
  busy.value = true

  try {
    await action()

    if (message) {
      menu.ui.notify(message)
    }

    return true
  } catch (error) {
    const errors = errorsOf(error)

    menu.ui.fail(errors.length ? new Error(errors.join('; ')) : error)

    return false
  } finally {
    busy.value = false
  }
}

async function duplicate(): Promise<void> {
  const template = props.template

  await attempt(async () => {
    const detail = await signaturesApi.get(template.pk)

    await templates.create(signatureCopy(detail.template, template.signature_id, template.name))
  }, `Created a copy of ${template.name}`)
}

async function remove(): Promise<void> {
  const template = props.template
  const wasActive = props.active

  if (await attempt(() => templates.remove(template.pk), `Deleted ${template.name}`)) {
    if (wasActive && templates.activeId) {
      await templates.setActive(templates.activeId).catch(menu.ui.fail)
    }
  } else {
    confirming.value = false
    refocus()
  }
}

function run(action: SignatureAction): void {
  const template = props.template

  switch (action) {
    case 'open':      emit('select', template.id); break
    case 'duplicate': void duplicate(); break
    case 'enable':    void attempt(() => templates.setEnabled(template.pk, true), `Enabled ${template.name}`); break
    case 'disable':   void attempt(() => templates.setEnabled(template.pk, false), `Disabled ${template.name}`); break
    case 'copy':      void menu.copy(template.signature_id, 'Signature id copied'); break
    case 'delete':    confirming.value = true; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Delete' && props.template.source === 'user') {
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
  <div ref="root" class="p-sig-row" :class="{ 'is-selecting': selecting, 'is-selected': selected }" @click.capture="onClickCapture">
    <button v-if="!confirming" type="button" class="p-sig-row__box" role="checkbox" :aria-checked="selected" :aria-label="`Select ${template.name}`" @click.stop="(event: MouseEvent) => !event.shiftKey && emit('pick', template.pk, 'toggle')">
      <span><PIcon v-if="selected" name="check" :size="10" /></span>
    </button>

    <PRowConfirm v-if="confirming" :message="`Delete ${template.name}?`" :busy="busy" @keep="keep" @confirm="remove" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <PNavRow
          :active="active"
          :label="template.name"
          :title="template.signature_id"
          :class="{ 'is-off': !template.is_active }"
          @click="emit('select', template.id)"
          @keydown="onKey"
        >
          <template #leading>
            <span class="p-sig-row__sev" :style="{ background: `var(--sev-${template.severity}-fill)` }" :title="template.severity" />
          </template>
          <template v-if="!template.is_active" #trailing>
            <span class="p-sig-row__off">Off</span>
          </template>
        </PNavRow>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="template.signature_id" mono @pick="run" />
    </ContextMenu>
  </div>
</template>

<style scoped>
.p-sig-row__sev {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 50%;
}

.p-sig-row__off {
  font-size: 10.5px;
  font-weight: 500;
  color: var(--fg-faint);
}

.is-off :deep(.p-nav-row__label) {
  color: var(--fg-faint);
}

.is-off .p-sig-row__sev {
  opacity: 0.5;
}

.p-sig-row {
  position: relative;
}

.p-sig-row.is-selected :deep(.p-nav-row) {
  background: var(--hover);
  color: var(--fg);
  opacity: 1;
}

.p-sig-row__box {
  position: absolute;
  inset: 0 auto 0 0;
  z-index: 1;
  display: grid;
  place-items: center;
  width: 23px;
  opacity: 0;
}

.p-sig-row__box span {
  display: grid;
  place-items: center;
  width: 13px;
  height: 13px;
  border-radius: 3px;
  box-shadow: inset 0 0 0 1px var(--fg-faint);
}

.is-selected .p-sig-row__box span {
  background: var(--fg);
  box-shadow: none;
  color: var(--bg);
}

.p-sig-row:hover .p-sig-row__box,
.is-selecting .p-sig-row__box,
.p-sig-row__box:focus-visible {
  opacity: 1;
}

.p-sig-row:hover .p-sig-row__sev,
.is-selecting .p-sig-row__sev {
  visibility: hidden;
}
</style>
