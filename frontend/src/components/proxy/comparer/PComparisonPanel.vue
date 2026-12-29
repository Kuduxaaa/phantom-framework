<script setup lang="ts">
/**
 * Side panel to save the open comparison under a name ("Save as…") or to
 * edit a saved comparison's title and note.
 *
 * Shows the two compared requests and the part and view that are kept
 * with it. Saving as creates a new comparison and opens it; editing
 * changes the saved one in place. Two-way bound via `v-model:open`.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PInput from '@/components/atoms/PInput.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import type { Comparison } from '@/api/comparerTypes'
import { useComparerStore } from '@/stores/comparer'
import { useComparisonsStore } from '@/stores/comparisons'
import { useUiStore } from '@/stores/ui'
import { VIEWS, comparisonTitle, sideLabel } from '@/utils/comparerOptions'

interface Props {
  edit?: Comparison | null
}

const props = withDefaults(defineProps<Props>(), { edit: null })

const open = defineModel<boolean>('open', { default: false })

const comparer = useComparerStore()
const comparisons = useComparisonsStore()
const ui = useUiStore()

const name = ref<string>('')
const note = ref<string>('')
const busy = ref<boolean>(false)
const error = ref<string | null>(null)

const subject = computed<Comparison | null>(() => props.edit ?? comparer.current)
const heading = computed<string>(() => (props.edit ? 'Comparison details' : 'Save comparison'))
const viewLabel = computed<string>(() => VIEWS.find((item) => item.id === (subject.value?.options.view ?? comparer.options.view))?.label ?? 'Split')
const part = computed<string>(() => ((subject.value?.options.part ?? comparer.options.part) === 'request' ? 'Requests' : 'Responses'))
const canSave = computed<boolean>(() => name.value.trim() !== '' && !busy.value)

watch(open, (value) => {
  if (!value) {
    return
  }

  error.value = null
  name.value = props.edit?.title ?? (comparer.current?.saved ? `${comparisonTitle(comparer.current)} copy` : '')
  note.value = props.edit?.note ?? ''
})

async function submit(): Promise<void> {
  if (!canSave.value) {
    return
  }

  busy.value = true
  error.value = null

  try {
    const title = name.value.trim()
    const text = note.value.trim() || null

    if (props.edit) {
      await comparisons.update(props.edit.id, { title, note: text })
      ui.notify(`Saved ${title}`)
    } else {
      await comparer.saveAs(title, text)
      ui.notify(`Saved comparison ${title}`)
    }

    open.value = false
  } catch (failure) {
    error.value = failure instanceof Error ? failure.message : 'Cannot save the comparison'
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <PComposer
    v-model:open="open"
    :title="heading"
    description="A saved comparison keeps the two requests by reference and how they are compared. It is listed under Comparisons in the sidebar and can be linked from notes."
  >
    <section class="p-composer-section">
      <div class="p-composer-section__head">
        <h3 class="p-composer-section__title">Name</h3>
      </div>

      <PFormField label="Title" required>
        <PInput v-model="name" placeholder="Login as admin vs as user" autofocus @keydown.enter.prevent="submit" />
      </PFormField>

      <PFormField label="Note" hint="Why these two are compared, what changed.">
        <PTextarea v-model="note" :rows="5" placeholder="The role check only runs on the second request…" />
      </PFormField>
    </section>

    <section class="p-composer-section">
      <div class="p-composer-section__head">
        <h3 class="p-composer-section__title">Compared</h3>
        <p class="p-composer-section__hint">{{ part }} · {{ viewLabel }} view. Bodies stay in history; a deleted request reads as missing.</p>
      </div>

      <dl class="p-cmp-panel__sides">
        <div v-for="side in (['left', 'right'] as const)" :key="side" class="p-cmp-panel__side">
          <dt>{{ side === 'left' ? 'A' : 'B' }}</dt>
          <dd :class="{ 'is-missing': subject?.[side]?.missing }">
            {{ sideLabel(subject?.[side] ?? null) }}
            <span v-if="subject?.[side]?.missing" class="p-cmp-panel__gone">deleted from history</span>
          </dd>
        </div>
      </dl>
    </section>

    <p v-if="error" class="p-cmp-panel__error" role="alert">{{ error }}</p>

    <template #footer="{ close }">
      <PButton variant="ghost" :disabled="busy" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="!canSave" @click="submit">{{ busy ? 'Saving…' : edit ? 'Save changes' : 'Save comparison' }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-cmp-panel__sides {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 0;
}

.p-cmp-panel__side {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 12px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-cmp-panel__side dt {
  width: 22px;
  height: 22px;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border-radius: var(--r-2);
  background: var(--surface-3);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-cmp-panel__side dd {
  min-width: 0;
  margin: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg);
}

.p-cmp-panel__side dd.is-missing {
  color: var(--fg-faint);
}

.p-cmp-panel__gone {
  margin-left: 8px;
  font-family: var(--font-sans);
  font-size: var(--t-xs);
  color: var(--warn);
}

.p-cmp-panel__error {
  margin: 0;
  font-size: var(--t-base);
  color: var(--err);
}
</style>
