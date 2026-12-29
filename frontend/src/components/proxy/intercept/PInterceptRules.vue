<script setup lang="ts">
/**
 * Editor for intercept rules, in the composer side panel.
 *
 * Each rule reads as a sentence: "Hold requests where Host contains
 * api." or "Skip responses where Type equals image/png". Rules are edited
 * on a local copy and saved as one ordered list; the backend validates
 * them (a bad regular expression, a response-only field on requests) and
 * its message names the rule. Holding happens only for items that match
 * no Skip rule and, when Hold rules exist, at least one of them.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PInterceptRuleRow from './PInterceptRuleRow.vue'
import type { InterceptRule } from '@/api/types'
import { useInterceptStore } from '@/stores/intercept'
import { useUiStore } from '@/stores/ui'
import { newRule } from '@/utils/interceptQueue'

const open = defineModel<boolean>('open', { default: false })

const intercept = useInterceptStore()
const ui = useUiStore()

const draft = ref<InterceptRule[]>([])
const saving = ref<boolean>(false)

const saved = computed<InterceptRule[]>(() => intercept.options?.rules ?? [])

const dirty = computed<boolean>(() => JSON.stringify(draft.value) !== JSON.stringify(saved.value))

watch(open, (value) => {
  if (value) {
    draft.value = saved.value.map((rule) => ({ ...rule }))
  }
})

function addRule(): void {
  draft.value.push(newRule(crypto.randomUUID()))
}

function removeRule(index: number): void {
  draft.value.splice(index, 1)
}

async function save(): Promise<void> {
  saving.value = true

  try {
    await intercept.saveRules(draft.value)
    ui.notify(draft.value.length ? `Saved ${draft.value.length} ${draft.value.length === 1 ? 'rule' : 'rules'}` : 'Rules cleared')
    open.value = false
  } catch (error) {
    ui.fail(error)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <PComposer
    v-model:open="open"
    title="Intercept rules"
    description="Choose what stops in Intercept. Items matching a Skip rule always pass. When Hold rules exist, only items matching one of them are held."
  >
    <div v-if="!draft.length" class="p-rules__empty">
      <p>No rules yet — every {{ intercept.options?.responses ? 'request and response' : 'request' }} that passes the scope option is held.</p>
    </div>

    <TransitionGroup name="p-rules__item" tag="div" class="p-rules">
      <PInterceptRuleRow v-for="(rule, index) in draft" :key="rule.id" :rule="rule" @remove="removeRule(index)" />
    </TransitionGroup>

    <button type="button" class="p-rules__add" @click="addRule">
      <PIcon name="plus" :size="14" />
      Add rule
    </button>

    <template #footer="{ close }">
      <PButton variant="ghost" :disabled="saving" @click="close">Cancel</PButton>
      <PButton variant="accent" :disabled="saving || !dirty" @click="save">{{ saving ? 'Saving…' : 'Save rules' }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-rules {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-rules__empty p {
  margin: 0;
  padding: 14px 16px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-subtle);
}

.p-rules__add {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  height: 40px;
  border-radius: var(--r-3);
  border: 1px dashed var(--line-strong);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease);
}

.p-rules__add:hover {
  color: var(--fg);
  border-color: var(--fg-faint);
}

.p-rules__item-enter-active {
  transition:
    opacity 200ms var(--ease-out),
    transform 260ms var(--ease-out);
}

.p-rules__item-leave-active {
  transition:
    opacity 140ms var(--ease),
    transform 140ms var(--ease);
}

.p-rules__item-enter-from,
.p-rules__item-leave-to {
  opacity: 0;
  transform: translateY(-6px);
}
</style>
