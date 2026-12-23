<script setup lang="ts">
/**
 * One signature in the catalogue: severity dot, name, id and an "Off"
 * mark when disabled. Click opens it; right click (or Shift+F10) opens
 * its menu (`utils/menus/signature.ts`): open, duplicate as custom,
 * enable or disable, copy its id, and delete a custom one (Delete asks
 * in the row too).
 */

import { computed, nextTick, ref } from 'vue'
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

interface Props {
  template: SignatureTemplate
  active:   boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ select: [id: string] }>()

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
  <div ref="root">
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
            <span class="p-sig-row__sev" :style="{ background: `var(--sev-${template.severity})` }" :title="template.severity" />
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

.is-off {
  opacity: 0.55;
}
</style>
