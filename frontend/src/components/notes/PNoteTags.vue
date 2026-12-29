<script setup lang="ts">
/**
 * The workspace's research tags on a note: chips that can be removed, and
 * the shared tag picker to add an existing tag or create one with a
 * colour. Saved on the backend at once.
 */

import { computed, ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTagChip from '@/components/annotations/PTagChip.vue'
import PTagPicker from '@/components/annotations/PTagPicker.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import type { TagColor } from '@/api/annotationTypes'
import type { Note } from '@/api/notesTypes'
import { useAnnotationsStore } from '@/stores/annotations'
import { useNotesStore } from '@/stores/notes'
import { useUiStore } from '@/stores/ui'

interface Props {
  note:      Note
  readonly?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  readonly: false,
})

const annotations = useAnnotationsStore()
const notes = useNotesStore()
const ui = useUiStore()

const open = ref<boolean>(false)
const busy = ref<boolean>(false)

const tags = computed(() => props.note.tag_ids.map((id) => annotations.tagById.get(id)).filter((tag) => tag !== undefined))

async function save(tagIds: number[]): Promise<void> {
  busy.value = true

  try {
    await notes.update(props.note.id, { tag_ids: tagIds })
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function toggle(tagId: number, add: boolean): void {
  const current = props.note.tag_ids

  void save(add ? [...current, tagId] : current.filter((id) => id !== tagId))
}

async function create(name: string, color: TagColor): Promise<void> {
  try {
    const tag = await annotations.createTag(name, color)

    await save([...props.note.tag_ids, tag.id])
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <div class="p-note-tags">
    <PTagChip
      v-for="tag in tags"
      :key="tag!.id"
      :name="tag!.name"
      :color="tag!.color"
      :removable="!readonly"
      @remove="toggle(tag!.id, false)"
    />

    <Popover v-if="!readonly" v-model:open="open">
      <PopoverTrigger as-child>
        <button type="button" class="p-note-tags__add" aria-label="Tag this note">
          <PIcon name="tag" :size="12" />
          Tag
        </button>
      </PopoverTrigger>

      <PopoverContent align="start" class="p-0">
        <PTagPicker :targets="[{ tag_ids: note.tag_ids }]" :busy="busy" @toggle="toggle" @create="create" />
      </PopoverContent>
    </Popover>
  </div>
</template>

<style scoped>
.p-note-tags {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.p-note-tags__add {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 24px;
  padding: 0 7px;
  margin-left: -7px;
  border-radius: var(--r-1);
  font-size: var(--t-base);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-tag-chip + .p-note-tags__add {
  margin-left: 0;
}

.p-note-tags__add:hover {
  color: var(--fg);
  background: var(--hover);
}
</style>
