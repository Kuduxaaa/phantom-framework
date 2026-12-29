<script setup lang="ts">
/**
 * Heading of a group of signatures: its name, how many match, and a menu
 * for all of them (a search or a filter narrows it): turn them on or
 * off, or delete them when none is built in. Deleting asks in place.
 * Right click, Shift+F10 or the dots open the menu.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { SignatureBulkAction, SignatureGroup } from '@/api/types'
import { onMenuKey, openMenuAt } from '@/utils/menuKey'
import { signatureGroupMenu } from '@/utils/menus/signature'

const props = defineProps<{ group: SignatureGroup; busy: boolean }>()

const emit = defineEmits<{ act: [action: SignatureBulkAction] }>()

const confirming = ref<boolean>(false)

const menu = computed(() => signatureGroupMenu(props.group))
const count = computed<string>(() => `${props.group.total.toLocaleString()} ${props.group.total === 1 ? 'signature' : 'signatures'}`)

/**
 * The group as words: `file-inclusion` reads "File inclusion".
 */
const label = computed<string>(() => {
  const words = props.group.name.replace(/[-_]/g, ' ')

  return words.charAt(0).toUpperCase() + words.slice(1)
})

function pick(action: SignatureBulkAction): void {
  if (action === 'delete') confirming.value = true
  else emit('act', action)
}

function remove(): void {
  confirming.value = false
  emit('act', 'delete')
}
</script>

<template>
  <PRowConfirm v-if="confirming" :message="`Delete ${count}?`" :busy="busy" @keep="confirming = false" @confirm="remove" />

  <ContextMenu v-else :modal="false">
    <ContextMenuTrigger as-child>
      <div class="p-sig-head">
        <h3>{{ label }} <span>{{ group.total.toLocaleString() }}</span></h3>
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
  height: 32px;
  padding: 4px 4px 0 8px;
}

.p-sig-head h3 {
  margin: 0;
  font-size: var(--t-sm);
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
