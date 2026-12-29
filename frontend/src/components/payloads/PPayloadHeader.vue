<script setup lang="ts">
/**
 * Header of an open collection: the name (renamed in place), who owns it,
 * counts and dates, and the collection actions. Category, tags and
 * description are edited below it in `PPayloadDetails`.
 */

import { computed, ref, watch } from 'vue'
import PPayloadActions from './PPayloadActions.vue'
import type { PayloadCollection } from '@/api/payloadTypes'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { formatSize } from '@/utils/payloads'
import { counted } from '@/utils/scanView'
import { fmtRel } from '@/utils/time'

interface Props {
  collection: PayloadCollection
}

const props = defineProps<Props>()

const emit = defineEmits<{ import: [] }>()

const actions = usePayloadActions()

const name = ref<string>(props.collection.name)

watch(() => props.collection.name, (value) => {
  name.value = value
})

/**
 * Whose list it is, how much it holds and when it last changed.
 */
const facts = computed<string>(() => {
  const { item_count: count, total_bytes: bytes, updated_at: updated, created_at: created, archived, actor, read_only, builtin } = props.collection

  return [
    builtin ? 'Built-in, read-only' : '',
    archived ? 'Archived' : '',
    count ? `${counted(count, 'payload')}, ${formatSize(bytes)}` : '',
    count && !builtin ? `changed ${fmtRel(new Date(updated ?? created))}` : '',
    actor === 'agent' && !read_only ? 'made by an agent' : '',
  ].filter(Boolean).join(' · ')
})

async function rename(): Promise<void> {
  const value = name.value.trim()

  if (!value || value === props.collection.name || props.collection.read_only) {
    name.value = props.collection.name

    return
  }

  if (!(await actions.update(props.collection.id, { name: value }))) {
    name.value = props.collection.name
  }
}
</script>

<template>
  <header class="p-payhead">
    <div class="p-payhead__main">
      <div class="p-payhead__title">
        <h1 class="sr-only">{{ collection.name }}</h1>
        <input
          v-model="name"
          class="p-payhead__name"
          aria-label="Collection name"
          spellcheck="false"
          maxlength="120"
          :disabled="collection.archived || collection.read_only"
          @keydown.enter="($event.target as HTMLInputElement).blur()"
          @keydown.esc="name = collection.name; ($event.target as HTMLInputElement).blur()"
          @blur="rename"
        />
      </div>

      <p class="p-payhead__meta">
        <span>{{ facts }}</span>
      </p>
    </div>

    <PPayloadActions :collection="collection" @import="emit('import')" />
  </header>
</template>

<style scoped>
.p-payhead {
  display: flex;
  align-items: flex-start;
  gap: 16px;
}

.p-payhead__main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.p-payhead__title {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.p-payhead__name {
  min-width: 0;
  max-width: 100%;
  field-sizing: content;
  margin-left: -6px;
  padding: 2px 6px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: transparent;
  font-family: var(--font-display);
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
  color: var(--fg);
  transition: background-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.p-payhead__name:hover:not(:disabled) {
  background: var(--hover);
}

.p-payhead__name:focus {
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-payhead__meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  margin: 0;
  font-size: var(--t-md);
  color: var(--fg-subtle);
}

@media (max-width: 639.98px) {
  .p-payhead {
    flex-direction: column;
    align-items: stretch;
    gap: 12px;
  }
}
</style>
