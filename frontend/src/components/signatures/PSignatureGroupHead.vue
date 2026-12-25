<script setup lang="ts">
/**
 * Heading of a group of signatures, with a menu for all the group lists
 * now (so a search or a filter narrows it): turn them on or off, or
 * delete them when they are not built in. Deleting asks in place.
 * Right click, Shift+F10 or the dots open the menu.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { SignatureBulkAction } from '@/api/types'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import type { SignatureTemplate } from '@/types'
import { onMenuKey, openMenuAt } from '@/utils/menuKey'
import { signatureGroupMenu } from '@/utils/menus/signature'

const props = defineProps<{ label: string; items: SignatureTemplate[] }>()

const templates = useTemplatesStore()
const ui = useUiStore()

const confirming = ref<boolean>(false)
const busy = ref<boolean>(false)

const menu = computed(() => signatureGroupMenu(props.items))
const count = computed<string>(() => `${props.items.length.toLocaleString()} ${props.items.length === 1 ? 'signature' : 'signatures'}`)

const DONE: Record<SignatureBulkAction, string> = { on: 'Turned on', off: 'Turned off', delete: 'Deleted' }

async function apply(action: SignatureBulkAction): Promise<void> {
  busy.value = true

  try {
    const changed = await templates.bulk(props.items.map((item) => item.pk), action)

    ui.notify(`${DONE[action]} ${changed.toLocaleString()} ${changed === 1 ? 'signature' : 'signatures'}`)
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
    confirming.value = false
  }
}

function pick(action: SignatureBulkAction): void {
  if (action === 'delete') confirming.value = true
  else void apply(action)
}
</script>

<template>
  <PRowConfirm v-if="confirming" :message="`Delete ${count}?`" :busy="busy" @keep="confirming = false" @confirm="apply('delete')" />

  <ContextMenu v-else :modal="false">
    <ContextMenuTrigger as-child>
      <div class="p-sig-head">
        <h3>{{ label }}</h3>
        <button type="button" :disabled="busy" :aria-label="`Actions for ${count} in ${label}`" :title="`Actions for ${count}`" @click="(event) => openMenuAt(event.currentTarget as HTMLElement)" @keydown="onMenuKey">
          <PIcon name="more" :size="13" />
        </button>
      </div>
    </ContextMenuTrigger>
    <PObjectMenu :items="menu" :label="count" @pick="pick" />
  </ContextMenu>
</template>

<style scoped>
.p-sig-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  min-height: 28px;
  padding: 4px 4px 0 8px;
}

.p-sig-head h3 {
  margin: 0;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-sig-head button {
  display: grid;
  place-items: center;
  width: 22px;
  height: 22px;
  border: 0;
  border-radius: var(--r-2);
  background: none;
  color: var(--fg-faint);
  cursor: pointer;
  opacity: 0;
}

.p-sig-head:hover button,
.p-sig-head button:focus-visible {
  opacity: 1;
}

.p-sig-head button:hover {
  color: var(--fg);
  background: var(--surface-2);
}
</style>
