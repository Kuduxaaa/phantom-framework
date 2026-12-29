<script setup lang="ts">
/**
 * The target's description, written straight on the page: a line that
 * invites one while it is empty. It saves itself shortly after the last
 * key, when the field is left and when the page is, like notes do.
 */

import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useDebounceFn, useEventListener } from '@vueuse/core'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { Target } from '@/types'

interface Props {
  target: Target
}

const SAVE_DELAY_MS = 700

const props = defineProps<Props>()

const targets = useTargetsStore()
const ui = useUiStore()

const draft = ref<string>('')
const state = ref<'idle' | 'saving' | 'saved' | 'error'>('idle')
const area = ref<HTMLTextAreaElement | null>(null)

const dirty = computed<boolean>(() => draft.value.trim() !== (props.target.description ?? '').trim())

function fit(): void {
  if (area.value) {
    area.value.style.height = 'auto'
    area.value.style.height = `${area.value.scrollHeight}px`
  }
}

/**
 * Follow the saved description when another target is shown (what was
 * typed for the one before is saved first), or when it changes while
 * the draft holds no unsaved edits.
 */
watch(
  () => [props.target.id, props.target.description] as const,
  ([id, description], previous) => {
    const switched = !previous || previous[0] !== id
    const untouched = draft.value.trim() === (previous?.[1] ?? '').trim()

    if (previous && switched && !untouched) {
      void write(previous[0], draft.value)
    }

    if (switched || untouched) {
      draft.value = description ?? ''
      state.value = switched ? 'idle' : state.value
    }
  },
  { immediate: true },
)

async function write(id: number, text: string): Promise<void> {
  state.value = 'saving'

  try {
    await targets.update(id, { description: text.trim() || null })
    state.value = 'saved'
  } catch (error) {
    state.value = 'error'
    ui.fail(error)
  }
}

function save(): void {
  if (dirty.value) {
    void write(props.target.id, draft.value)
  }
}

const saveSoon = useDebounceFn(save, SAVE_DELAY_MS)

watch(draft, () => {
  void nextTick(fit)

  if (dirty.value) {
    void saveSoon()
  }
})

onMounted(fit)
onBeforeUnmount(save)
useEventListener(window, 'pagehide', save)
</script>

<template>
  <div class="p-target-text">
    <textarea ref="area" v-model="draft" rows="1" aria-label="Description" placeholder="Add a description: what it is, limits, who to ask" @blur="save" />
    <p v-if="state !== 'idle'" class="p-target-text__state" :class="{ 'is-error': state === 'error' }" role="status">
      {{ state === 'saving' ? 'Saving…' : state === 'saved' && !dirty ? 'Saved' : state === 'error' ? 'Not saved' : '' }}
    </p>
  </div>
</template>

<style scoped>
.p-target-text textarea {
  display: block;
  width: 100%;
  padding: 0;
  border: 0;
  outline: none;
  resize: none;
  overflow: hidden;
  background: transparent;
  font-size: var(--t-md);
  line-height: 1.65;
  color: var(--fg);
}

.p-target-text textarea::placeholder {
  color: var(--fg-faint);
}

.p-target-text__state {
  min-height: 16px;
  margin: 4px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-target-text__state.is-error {
  color: var(--err);
}
</style>
