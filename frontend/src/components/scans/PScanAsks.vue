<script setup lang="ts">
/**
 * What a running scan's research needs from the user: a yes for a request
 * that changes data, or an answer only they can give.
 */

import { computed, ref } from 'vue'
import PAgentApproval from '@/components/agent/PAgentApproval.vue'
import PButton from '@/components/atoms/PButton.vue'
import type { ScanResearchState } from '@/composables/useScanResearch'
import { t } from '@/i18n'

interface Props {
  research: ScanResearchState
}

const props = defineProps<Props>()

const answers = ref<Record<number, string>>({})

const approvals = computed(() => props.research.data.value?.approvals ?? [])
const questions = computed(() => (props.research.data.value?.hypotheses ?? []).filter((item) => item.state === 'needs_input'))

async function answer(id: number): Promise<void> {
  const text = answers.value[id]?.trim()

  if (text && await props.research.answer(id, text)) {
    delete answers.value[id]
  }
}
</script>

<template>
  <section v-if="approvals.length || questions.length" class="p-asks" aria-live="polite">
    <h2>{{ t('scans.research.asks') }}</h2>
    <PAgentApproval v-for="approval in approvals" :key="approval.id" :approval="approval" fallback="" @decide="(decision) => research.decide(approval.id, decision)" />
    <form v-for="item in questions" :key="item.id" @submit.prevent="answer(item.id)">
      <p>{{ item.question }}<small>{{ item.statement }}</small></p>
      <div>
        <input v-model="answers[item.id]" :aria-label="t('scans.research.answer')" :placeholder="t('scans.research.answer')" maxlength="3000">
        <PButton variant="primary" size="md" type="submit" :disabled="research.busy.value || !answers[item.id]?.trim()">{{ t('scans.research.send') }}</PButton>
      </div>
    </form>
  </section>
</template>

<style scoped>
.p-asks {
  display: grid;
  gap: 14px;
  padding: 20px 24px;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-asks h2 {
  margin: 0;
  font-size: var(--t-base);
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-asks p {
  margin: 0 0 10px;
  font-size: var(--t-md);
  line-height: 1.5;
  overflow-wrap: anywhere;
}

.p-asks small {
  display: block;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-asks form > div {
  display: flex;
  gap: 8px;
}

.p-asks input {
  flex: 1;
  min-width: 0;
  height: 36px;
  padding: 0 12px;
  border: 0;
  border-radius: var(--r-3);
  background: var(--hover);
  font-size: var(--t-base);
  color: var(--fg);
  outline: none;
}

.p-asks input:focus {
  box-shadow: inset 0 0 0 1px var(--line-strong);
}
</style>
