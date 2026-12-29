<script setup lang="ts">
/**
 * Collection actions: import, export (format and separator), and the ⋯
 * menu, the same items as the collection's right-click menu in the
 * sidebar (`collectionMenu`): duplicate, export, copy link, attach,
 * archive or restore, and delete with an in-place confirmation.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { PayloadCollection } from '@/api/payloadTypes'
import { usePayloadCollectionMenu } from '@/composables/usePayloadCollectionMenu'
import { collectionMenu, PAYLOAD_EXPORTS } from '@/utils/menus/payloads'

interface Props {
  collection: PayloadCollection
}

const props = defineProps<Props>()

const emit = defineEmits<{ import: [] }>()

const collectionActions = usePayloadCollectionMenu()

const confirming = ref<boolean>(false)

const items = computed(() => collectionMenu(props.collection, false))
</script>

<template>
  <div class="p-payacts">
    <template v-if="confirming">
      <span class="p-payacts__warn">Delete {{ collection.item_count.toLocaleString() }} items for good?</span>
      <button type="button" class="p-payacts__button" @click="confirming = false">Cancel</button>
      <button type="button" class="p-payacts__button is-danger" @click="collectionActions.actions.remove(collection); confirming = false">Delete</button>
    </template>

    <template v-else>
      <button v-if="collection.read_only" type="button" class="p-payacts__button is-primary" @click="collectionActions.actions.duplicate(collection)">
        <PIcon name="copy" :size="14" />
        Make a copy
      </button>

      <button v-else type="button" class="p-payacts__button" :disabled="collection.archived" @click="emit('import')">
        <PIcon name="upload" :size="14" />
        Import
      </button>

      <DropdownMenu>
        <DropdownMenuTrigger as-child>
          <button v-if="collection.item_count" type="button" class="p-payacts__button">
            <PIcon name="download" :size="14" />
            Export
          </button>
        </DropdownMenuTrigger>

        <DropdownMenuContent align="end" :side-offset="6" class="w-56">
          <DropdownMenuLabel class="p-payacts__label">Export {{ collection.item_count.toLocaleString() }} items</DropdownMenuLabel>
          <DropdownMenuItem v-for="item in PAYLOAD_EXPORTS" :key="item.key" @select="collectionActions.download(collection, item)">
            {{ item.label }}
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>

      <DropdownMenu>
        <DropdownMenuTrigger as-child>
          <button type="button" class="p-payacts__icon" aria-label="More actions">
            <PIcon name="more" :size="16" />
          </button>
        </DropdownMenuTrigger>

        <PObjectMenu variant="dropdown" :items="items" :label="collection.name" @pick="(action) => collectionActions.run(collection, action, () => (confirming = true))" />
      </DropdownMenu>
    </template>
  </div>
</template>

<style scoped>
.p-payacts {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  min-height: 34px;
}

.p-payacts__button {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 32px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-payacts__button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-payacts__button:disabled {
  opacity: 0.4;
}

.p-payacts__button.is-primary {
  color: var(--bg);
  background: var(--fg);
  box-shadow: none;
}

.p-payacts__button.is-primary:hover:not(:disabled) {
  color: var(--bg);
  background: color-mix(in srgb, var(--fg) 88%, transparent);
}

.p-payacts__button.is-danger {
  color: var(--on-solid);
  background: var(--danger-solid);
  box-shadow: none;
}

.p-payacts__icon {
  width: 32px;
  height: 32px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  color: var(--fg-faint);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-payacts__icon:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-payacts__warn {
  font-size: var(--t-base);
  color: var(--err);
  animation: p-payacts-in var(--dur) var(--ease-out);
}

.p-payacts__label {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

@keyframes p-payacts-in {
  from {
    opacity: 0;
    transform: translateX(6px);
  }
}
</style>
