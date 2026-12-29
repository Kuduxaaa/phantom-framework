<script setup lang="ts">
/**
 * Body of the tag popover: a search field, the workspace's tags as checkable
 * rows, and "Create" for a name that does not exist yet, with a colour
 * choice. A row is checked when every target carries the tag and shows a
 * dash when only some do. Enter applies the first match, or creates the
 * typed tag.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagCreateRow from './PTagCreateRow.vue'
import type { TagColor } from '@/api/annotationTypes'
import { useAnnotationsStore } from '@/stores/annotations'
import { tagCoverage } from '@/utils/rowSelection'
import { nextTagColor, tagHex } from '@/utils/tagColors'

interface Props {
  targets: { tag_ids: number[] }[]
  busy?:   boolean
}

const props = withDefaults(defineProps<Props>(), {
  busy: false,
})

const emit = defineEmits<{
  toggle: [tagId: number, add: boolean]
  create: [name: string, color: TagColor]
}>()

const annotations = useAnnotationsStore()

const input = ref<HTMLInputElement | null>(null)
const query = ref<string>('')
const color = ref<TagColor>(nextTagColor(annotations.tags.length))

const needle = computed<string>(() => query.value.trim())

const matches = computed(() => {
  const lower = needle.value.toLowerCase()

  return annotations.tags.filter((tag) => !lower || tag.name.toLowerCase().includes(lower))
})

const exact = computed<boolean>(() => annotations.tags.some((tag) => tag.name.toLowerCase() === needle.value.toLowerCase()))

watch(needle, () => (color.value = nextTagColor(annotations.tags.length)))

function coverage(tagId: number): 'all' | 'some' | 'none' {
  return tagCoverage(props.targets, tagId)
}

function toggle(tagId: number): void {
  emit('toggle', tagId, coverage(tagId) !== 'all')
}

function submit(): void {
  if (needle.value && !exact.value) {
    emit('create', needle.value, color.value)
    query.value = ''

    return
  }

  const first = matches.value[0]

  if (first) {
    toggle(first.id)
  }
}

onMounted(() => nextTick(() => input.value?.focus()))
</script>

<template>
  <div class="p-tagpick">
    <form class="p-tagpick__search" @submit.prevent="submit">
      <PIcon name="search" :size="13" />
      <input ref="input" v-model="query" type="text" placeholder="Find or create a tag" spellcheck="false" maxlength="48" aria-label="Tag name" />
    </form>

    <div class="p-tagpick__list" role="listbox" aria-multiselectable="true">
      <button
        v-for="tag in matches"
        :key="tag.id"
        type="button"
        role="option"
        class="p-tagpick__row"
        :aria-selected="coverage(tag.id) === 'all'"
        :disabled="busy"
        @click="toggle(tag.id)"
      >
        <span class="p-tagpick__check" :class="`is-${coverage(tag.id)}`">
          <PIcon v-if="coverage(tag.id) === 'all'" name="check" :size="11" />
          <span v-else-if="coverage(tag.id) === 'some'" class="p-tagpick__dash" />
        </span>
        <span class="p-tagpick__dot" :style="{ background: tagHex(tag.color) }" />
        <span class="p-tagpick__name">{{ tag.name }}</span>
        <span class="p-tagpick__count">{{ tag.count }}</span>
      </button>

      <p v-if="!matches.length && !needle" class="p-tagpick__empty">No tags yet. Type a name to create one.</p>
    </div>

    <PTagCreateRow v-if="needle && !exact" v-model:color="color" :needle="needle" :busy="busy" @create="submit" />
  </div>
</template>

<style scoped>
.p-tagpick {
  display: flex;
  flex-direction: column;
  width: 248px;
}

.p-tagpick__search {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 34px;
  padding: 0 9px;
  margin-bottom: 4px;
  border-bottom: 1px solid var(--line);
  color: var(--fg-faint);
}

.p-tagpick__search input {
  flex: 1;
  min-width: 0;
  border: 0;
  outline: none;
  background: transparent;
  font-size: var(--t-base);
  color: var(--fg);
}

.p-tagpick__list {
  max-height: 232px;
  overflow-y: auto;
}

.p-tagpick__row {
  display: flex;
  align-items: center;
  gap: 9px;
  width: 100%;
  height: 30px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: var(--t-base);
  color: var(--fg-muted);
  text-align: left;
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-tagpick__row:hover:not(:disabled) {
  background: var(--hover);
  color: var(--fg);
}

.p-tagpick__check {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-1);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  color: var(--bg);
}

.p-tagpick__check.is-all,
.p-tagpick__check.is-some {
  background: var(--fg);
  box-shadow: none;
}

.p-tagpick__dash {
  width: 7px;
  height: 1.5px;
  border-radius: 1px;
  background: var(--bg);
}

.p-tagpick__dot {
  width: 8px;
  height: 8px;
  flex-shrink: 0;
  border-radius: 50%;
}

.p-tagpick__name {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-tagpick__count {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-tagpick__empty {
  margin: 0;
  padding: 10px 9px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}
</style>
