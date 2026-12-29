<script setup lang="ts">
/**
 * Category, tags and description of a collection, each saved on its own
 * when it changes. Categories suggest the backend's list and the ones
 * already in use; tags are lower-case words added with Enter.
 */

import { computed, onMounted, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { payloadsApi } from '@/api/resources'
import type { PayloadCollection } from '@/api/payloadTypes'
import { usePayloadActions } from '@/composables/usePayloadActions'
import { usePayloadsStore } from '@/stores/payloads'

interface Props {
  collection: PayloadCollection
}

const props = defineProps<Props>()

const store = usePayloadsStore()
const actions = usePayloadActions()

const locked = computed<boolean>(() => props.collection.archived || props.collection.read_only)

const category = ref<string>('')
const description = ref<string>('')
const tag = ref<string>('')
const suggestions = ref<string[]>([])

watch(() => props.collection, (value) => {
  category.value = value.category ?? ''
  description.value = value.description ?? ''
}, { immediate: true })

onMounted(async () => {
  try {
    const list = await payloadsApi.categories()

    suggestions.value = [...new Set([...list.in_use, ...list.suggested])]
  } catch {
    suggestions.value = []
  }
})

async function saveCategory(): Promise<void> {
  const value = category.value.trim().toLowerCase()

  if (value !== (props.collection.category ?? '')) {
    await actions.update(props.collection.id, { category: value || null })
  }
}

async function saveDescription(): Promise<void> {
  const value = description.value.trim()

  if (value !== (props.collection.description ?? '')) {
    await actions.update(props.collection.id, { description: value || null })
  }
}

async function addTag(): Promise<void> {
  const value = tag.value.trim().toLowerCase()

  if (value && !props.collection.tags.includes(value)) {
    if (await actions.update(props.collection.id, { tags: [...props.collection.tags, value] })) {
      tag.value = ''
    }
  } else {
    tag.value = ''
  }
}

function removeTag(value: string): void {
  void actions.update(props.collection.id, { tags: props.collection.tags.filter((item) => item !== value) })
}
</script>

<template>
  <div class="p-paydetails" :class="{ 'is-readonly': locked }">
    <label class="p-paydetails__field is-wide">
      <input
        v-model="description"
        aria-label="Description"
        placeholder="Add a description: what this list is for, where it came from"
        :disabled="locked"
        @change="saveDescription"
        @keydown.enter="($event.target as HTMLInputElement).blur()"
      />
    </label>

    <label class="p-paydetails__field">
      <span>Category</span>
      <input
        v-model="category"
        list="p-payload-categories"
        placeholder="xss, sqli, wordlist…"
        spellcheck="false"
        :disabled="locked"
        @change="saveCategory"
        @keydown.enter="($event.target as HTMLInputElement).blur()"
      />
      <datalist id="p-payload-categories">
        <option v-for="item in suggestions" :key="item" :value="item" />
      </datalist>
    </label>

    <div class="p-paydetails__field is-tags">
      <span>Tags</span>
      <div class="p-paydetails__tags">
        <span v-for="item in collection.tags" :key="item" class="p-paydetails__tag">
          {{ item }}
          <button v-if="!locked" type="button" :aria-label="`Remove tag ${item}`" @click="removeTag(item)">
            <PIcon name="close" :size="10" />
          </button>
        </span>
        <input
          v-if="!locked"
          v-model="tag"
          placeholder="Add tag"
          spellcheck="false"
          aria-label="Add tag"
          @keydown.enter.prevent="addTag"
        />
      </div>
    </div>
  </div>
</template>

<style scoped>
.p-paydetails {
  display: grid;
  grid-template-columns: minmax(140px, 220px) minmax(0, 1fr);
  gap: 4px 16px;
}

.p-paydetails__field {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  height: 32px;
}

.p-paydetails__field.is-wide {
  grid-column: 1 / -1;
}

.p-paydetails__field > span {
  flex-shrink: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-paydetails__field.is-tags > span,
.p-paydetails__field.is-wide > span {
  width: auto;
}

.p-paydetails__field input,
.p-paydetails__tags input {
  flex: 1;
  min-width: 0;
  height: 28px;
  margin-left: -8px;
  padding: 0 8px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
  transition: background-color var(--dur-fast) var(--ease), box-shadow var(--dur-fast) var(--ease);
}

.p-paydetails__field input:hover:not(:disabled),
.p-paydetails__tags input:hover {
  background: var(--hover);
}

.p-paydetails__field input:focus,
.p-paydetails__tags input:focus {
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--focus);
}

.p-paydetails__field input::placeholder,
.p-paydetails__tags input::placeholder {
  color: var(--fg-faint);
}

.p-paydetails__tags {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 4px;
  overflow: hidden;
}

.p-paydetails__tags input {
  max-width: 140px;
}

.p-paydetails__tag {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 22px;
  padding: 0 4px 0 8px;
  border-radius: var(--r-1);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-muted);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
  white-space: nowrap;
}

.p-paydetails__tag button {
  display: inline-flex;
  padding: 3px;
  border-radius: 50%;
  color: var(--fg-faint);
}

.p-paydetails__tag button:hover {
  color: var(--fg);
  background: var(--hover);
}

@media (max-width: 639.98px) {
  .p-paydetails {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
