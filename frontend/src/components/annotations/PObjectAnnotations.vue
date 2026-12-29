<script setup lang="ts">
/**
 * Bookmark, tags and note of one target or finding, the same research
 * annotations History has for captured requests.
 *
 * A tag chip opens the tag's page, everything that carries it; its
 * tooltip says how many objects in the workspace do. The note field
 * shows once there is a note or one is started; it is plain Markdown that
 * saves itself shortly after typing stops, up to 4,000
 * characters.
 */

import { computed, nextTick, ref } from 'vue'
import { useRouter } from 'vue-router'
import { t } from '@/i18n'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectNote from './PObjectNote.vue'
import PTagChip from './PTagChip.vue'
import PTagPopover from './PTagPopover.vue'
import type { AnnotationKind, Tag } from '@/api/annotationTypes'
import { useObjectAnnotation } from '@/composables/useObjectAnnotation'
import { useNoteDraft } from '@/composables/useNoteDraft'
import { useAnnotationsStore } from '@/stores/annotations'
import { tagPath } from '@/utils/tagPage'

interface Props {
  kind:     Exclude<AnnotationKind, 'flow'>
  objectId: number
}

const props = defineProps<Props>()

const annotations = useAnnotationsStore()
const router = useRouter()

const id = computed<number>(() => props.objectId)
const { state, loaded, apply, toggleBookmark, removeTag } = useObjectAnnotation(props.kind, id)

const draftId = computed<number | null>(() => (loaded.value ? props.objectId : null))
const storedNote = computed<string | null>(() => state.value.note)
const { draft, state: noteState, edit } = useNoteDraft(draftId, storedNote, props.kind)

const root = ref<HTMLElement | null>(null)
const writing = ref<boolean>(false)
const tagsOpen = ref<boolean>(false)

const tags = computed<Tag[]>(() => state.value.tag_ids.map((tagId) => annotations.tagById.get(tagId)).filter((tag): tag is Tag => tag !== undefined))
const target = computed(() => [{ id: props.objectId, tag_ids: state.value.tag_ids }])

/**
 * Show the note field and write in it.
 */
async function write(): Promise<void> {
  writing.value = true
  await nextTick()
  root.value?.querySelector('textarea')?.focus()
}

function openTag(event: Event, tag: Tag): void {
  if ((event.target as HTMLElement).closest('button')) {
    return
  }

  void router.push(tagPath(tag.id))
}
</script>

<template>
  <section ref="root" class="p-objannot" :class="{ 'is-loading': !loaded }">
    <div class="p-objannot__row">
      <button
        type="button"
        class="p-objannot__star"
        :class="{ 'is-on': state.bookmarked }"
        :aria-pressed="state.bookmarked"
        :disabled="!loaded"
        :title="state.bookmarked ? t('common.annotations.removeBookmark') : t('common.annotations.bookmark')"
        @click="toggleBookmark"
      >
        <PIcon name="star" :size="15" />
      </button>

      <TransitionGroup name="p-objannot-tag" tag="div" class="p-objannot__tags">
        <span
          v-for="tag in tags"
          :key="tag.id"
          role="link"
          tabindex="0"
          class="p-objannot__chip"
          :title="t('common.annotations.tagged', { count: tag.count.toLocaleString() })"
          @click="openTag($event, tag)"
          @keydown.enter="openTag($event, tag)"
        >
          <PTagChip :name="tag.name" :color="tag.color" removable @remove="removeTag(tag.id)" />
        </span>
      </TransitionGroup>

      <PTagPopover v-model:open="tagsOpen" :targets="target" :kind="kind" @changed="apply">
        <button type="button" class="p-objannot__add" :disabled="!loaded" :aria-label="t('common.annotations.addTagAria')">
          <PIcon name="tag" :size="13" />
          {{ tags.length ? '' : t('common.annotations.addTag') }}
        </button>
      </PTagPopover>

      <button v-if="!draft && !writing" type="button" class="p-objannot__add" :disabled="!loaded" @click="write">
        <PIcon name="note" :size="13" />
        {{ t('common.annotations.addNote') }}
      </button>
    </div>

    <PObjectNote v-if="draft || writing" :draft="draft" :state="noteState" :disabled="!loaded" @edit="edit" />
  </section>
</template>

<style scoped>
.p-objannot {
  display: flex;
  flex-direction: column;
  gap: 10px;
  transition: opacity var(--dur) var(--ease);
}

.p-objannot.is-loading {
  opacity: 0.55;
}

.p-objannot__row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
  min-height: 28px;
}

.p-objannot__star {
  display: inline-flex;
  padding: 5px;
  margin-left: -5px;
  border-radius: var(--r-1);
  color: var(--fg-faint);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease),
    transform var(--dur-fast) var(--ease-out);
}

.p-objannot__star:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-objannot__star:active {
  transform: scale(0.86);
}

.p-objannot__star.is-on {
  color: var(--star);
}

.p-objannot__star.is-on :deep(path) {
  fill: currentColor;
}

.p-objannot__tags {
  display: contents;
}

.p-objannot__chip {
  display: inline-flex;
  border-radius: var(--r-1);
  cursor: pointer;
  outline: none;
  transition: transform var(--dur-fast) var(--ease-out);
}

.p-objannot__chip:focus-visible {
  box-shadow: 0 0 0 2px var(--accent-soft);
}

.p-objannot__chip:hover {
  transform: translateY(-1px);
}

.p-objannot__add {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    box-shadow var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-objannot__add:hover:not(:disabled),
.p-objannot__add[data-state='open'] {
  color: var(--fg);
  background: var(--hover);
}

.p-objannot-tag-enter-from,
.p-objannot-tag-leave-to {
  opacity: 0;
  transform: scale(0.9);
}

.p-objannot-tag-leave-active,
.p-objannot-tag-enter-active {
  transition:
    opacity var(--dur-fast) var(--ease),
    transform var(--dur-fast) var(--ease);
}
</style>
