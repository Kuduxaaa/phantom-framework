<script setup lang="ts">
/**
 * The target's description, written straight on the page: a line that
 * invites one while it is empty, and Save and Revert only while there is
 * something to save. Ctrl/Cmd+Enter saves.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { Target } from '@/types'

interface Props {
  target: Target
}

const props = defineProps<Props>()

const targets = useTargetsStore()
const ui = useUiStore()

const draft = ref<string>('')
const saving = ref<boolean>(false)
const area = ref<HTMLTextAreaElement | null>(null)

const dirty = computed<boolean>(() => draft.value.trim() !== (props.target.description ?? '').trim())

function fit(): void {
  if (area.value) {
    area.value.style.height = 'auto'
    area.value.style.height = `${area.value.scrollHeight}px`
  }
}

/**
 * Follow the saved description when another target is shown, or when it
 * changes while the draft holds no unsaved edits.
 */
watch(
  () => [props.target.id, props.target.description] as const,
  ([id, description], previous) => {
    const switched = !previous || previous[0] !== id
    const untouched = draft.value.trim() === (previous?.[1] ?? '').trim()

    if (switched || untouched) {
      draft.value = description ?? ''
    }
  },
  { immediate: true },
)

watch(draft, () => void nextTick(fit))
onMounted(fit)

async function save(): Promise<void> {
  if (!dirty.value) {
    return
  }

  saving.value = true

  try {
    await targets.update(props.target.id, { description: draft.value.trim() || null })
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <div class="p-target-text">
    <textarea ref="area" v-model="draft" rows="1" aria-label="Description" placeholder="Add a description: what it is, limits, who to ask" @keydown.ctrl.enter.prevent="save" @keydown.meta.enter.prevent="save" />
    <div v-if="dirty" class="p-target-text__bar">
      <PButton variant="ghost" size="sm" :disabled="saving" @click="draft = target.description ?? ''">Revert</PButton>
      <PButton variant="secondary" size="sm" :disabled="saving" @click="save">Save</PButton>
    </div>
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
  font-size: 14px;
  line-height: 1.65;
  color: var(--fg);
}

.p-target-text textarea::placeholder {
  color: var(--fg-faint);
}

.p-target-text__bar {
  display: flex;
  justify-content: flex-end;
  gap: 6px;
  margin-top: 8px;
}
</style>
