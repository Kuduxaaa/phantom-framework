<script setup lang="ts">
/**
 * What to do with the final output: open it in Repeater when it is a raw
 * HTTP request, or add it to a payload collection. Binary output cannot
 * be added as a payload; copy is on the value itself.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { PayloadCollection } from '@/api/payloadTypes'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { useDecoderStore } from '@/stores/decoder'
import { usePayloadsStore } from '@/stores/payloads'
import { strictText } from '@/utils/decoder/bytes'
import { looksLikeRequest } from '@/utils/decoder/chain'

interface Props {
  bytes: Uint8Array
}

const props = defineProps<Props>()

const store = useDecoderStore()
const payloads = usePayloadsStore()
const actions = usePayloadActions()

const text = computed<string | null>(() => strictText(props.bytes))
const isRequest = computed<boolean>(() => Boolean(text.value && looksLikeRequest(text.value)))
const collections = computed<PayloadCollection[]>(() => payloads.collections.filter((item) => !item.archived))

function onOpen(open: boolean): void {
  if (open && !payloads.loaded) {
    void payloads.load()
  }
}

function add(collection: PayloadCollection): void {
  if (text.value !== null) {
    void actions.append(collection.id, { text: text.value, source: { kind: 'manual' } })
  }
}
</script>

<template>
  <div class="p-dout">
    <button v-if="isRequest" type="button" class="p-dout__button" @click="store.toRepeater(text ?? '')">
      <PIcon name="refresh" :size="13" />
      Open in Repeater
    </button>

    <DropdownMenu @update:open="onOpen">
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-dout__button" :disabled="text === null || !text.length" :title="text === null ? 'Binary output cannot be a payload' : undefined">
          <PIcon name="payload" :size="13" />
          Add to payloads
        </button>
      </DropdownMenuTrigger>

      <DropdownMenuContent align="end" :side-offset="6" class="w-60">
        <DropdownMenuLabel class="p-dout__label">Collections</DropdownMenuLabel>
        <DropdownMenuItem v-for="collection in collections" :key="collection.id" @select="add(collection)">
          <span class="p-dout__name">{{ collection.name }}</span>
          <span class="p-dout__count">{{ collection.item_count.toLocaleString() }}</span>
        </DropdownMenuItem>
        <p v-if="!collections.length" class="p-dout__none">No collections yet. Create one in Payloads.</p>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>
</template>

<style scoped>
.p-dout {
  display: flex;
  gap: 6px;
}

.p-dout__button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-dout__button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-dout__button:disabled {
  opacity: 0.4;
}

.p-dout__label {
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-dout__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-dout__count {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-dout__none {
  margin: 0;
  padding: 6px 8px 8px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
