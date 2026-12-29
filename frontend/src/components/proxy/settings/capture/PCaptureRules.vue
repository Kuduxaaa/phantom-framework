<script setup lang="ts">
/**
 * Capture rules, edited on a local copy and saved as one ordered list.
 * Skip rules always win; when Record-only rules exist, an exchange must
 * match one of them. The backend validates every rule and its message
 * names the rule that is wrong.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PCaptureRuleRow from '@/components/proxy/rules/PCaptureRuleRow.vue'
import type { CaptureRule } from '@/api/captureTypes'
import { useCaptureStore } from '@/stores/capture'
import { MAX_RULES, newCaptureRule } from '@/utils/captureLimits'

const capture = useCaptureStore()

const draft = ref<CaptureRule[]>([])
const keys = ref<string[]>([])

const saved = computed<CaptureRule[]>(() => capture.settings?.rules ?? [])
const dirty = computed<boolean>(() => JSON.stringify(draft.value) !== JSON.stringify(saved.value))

function reset(): void {
  draft.value = saved.value.map((rule) => ({ ...rule }))
  keys.value = draft.value.map((rule) => rule.id ?? crypto.randomUUID())
}

watch(saved, reset, { immediate: true })

function add(): void {
  draft.value.push(newCaptureRule())
  keys.value.push(crypto.randomUUID())
}

function remove(index: number): void {
  draft.value.splice(index, 1)
  keys.value.splice(index, 1)
}

async function save(): Promise<void> {
  const count = draft.value.length

  await capture.saveCapture({ rules: draft.value }, count ? `Saved ${count} capture ${count === 1 ? 'rule' : 'rules'}` : 'Capture rules cleared')
}
</script>

<template>
  <div class="p-capture-rules">
    <div class="p-capture-rules__head">
      <span>Rules</span>
      <small>{{ draft.length }} / {{ MAX_RULES }}</small>
    </div>

    <p v-if="!draft.length" class="p-capture-rules__empty">No rules. Everything that passes the options above is recorded.</p>

    <TransitionGroup name="p-capture-rules__item" tag="div" class="p-capture-rules__list">
      <PCaptureRuleRow v-for="(rule, index) in draft" :key="keys[index]" :rule="rule" @remove="remove(index)" />
    </TransitionGroup>

    <div class="p-capture-rules__actions">
      <button type="button" class="p-capture-rules__add" :disabled="draft.length >= MAX_RULES" @click="add">
        <PIcon name="plus" :size="13" />
        Add rule
      </button>

      <Transition name="p-capture-rules__fade">
        <div v-if="dirty" class="p-capture-rules__save">
          <PButton variant="ghost" :disabled="capture.saving" @click="reset">Discard</PButton>
          <PButton variant="accent" :disabled="capture.saving" @click="save">{{ capture.saving ? 'Saving…' : 'Save rules' }}</PButton>
        </div>
      </Transition>
    </div>
  </div>
</template>

<style scoped>
.p-capture-rules {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-capture-rules__head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-capture-rules__head small {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-capture-rules__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-capture-rules__list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.p-capture-rules__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-capture-rules__add {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 32px;
  padding: 0 12px;
  border-radius: var(--r-2);
  border: 1px dashed var(--line-strong);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    border-color var(--dur-fast) var(--ease);
}

.p-capture-rules__add:hover:not(:disabled) {
  color: var(--fg);
  border-color: var(--fg-faint);
}

.p-capture-rules__save {
  display: flex;
  gap: 6px;
  margin-left: auto;
}

.p-capture-rules__item-enter-active,
.p-capture-rules__fade-enter-active,
.p-capture-rules__fade-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-capture-rules__item-enter-from,
.p-capture-rules__fade-enter-from,
.p-capture-rules__fade-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
</style>
