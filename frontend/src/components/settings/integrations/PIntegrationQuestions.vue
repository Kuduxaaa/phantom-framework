<script setup lang="ts">
/**
 * What was asked in Slack or Linear and what left Phantom as the answer,
 * newest first: who asked and where, the question, then the answer, or
 * why none was given.
 */

import { onMounted, ref } from 'vue'
import { integrationsApi } from '@/api/resources'
import type { IntegrationKind, IntegrationQuestion, QuestionState } from '@/api/integrationTypes'
import { t } from '@/i18n'
import type { MessageKey } from '@/i18n/keys'
import { fmtRel } from '@/utils/time'

interface Props {
  kind: IntegrationKind
}

const props = defineProps<Props>()

const questions = ref<IntegrationQuestion[] | null>(null)
const failure = ref<string | null>(null)

const STATES: Record<QuestionState, MessageKey> = {
  answering: 'integrations.questions.answering',
  answered:  'integrations.questions.answered',
  refused:   'integrations.questions.refused',
  failed:    'integrations.questions.failedOne',
}

async function load(): Promise<void> {
  failure.value = null

  try {
    questions.value = await integrationsApi.questions(props.kind)
  } catch (error) {
    failure.value = error instanceof Error ? error.message : String(error)
  }
}

onMounted(load)
</script>

<template>
  <p v-if="failure" class="p-integration-questions__note is-err" role="alert">{{ t('integrations.questions.failed', { error: failure }) }}</p>
  <span v-else-if="questions === null" class="phantom-skeleton p-integration-questions__loading" aria-hidden="true" />
  <p v-else-if="!questions.length" class="p-integration-questions__note">{{ t('integrations.questions.empty') }}</p>

  <ul v-else class="p-integration-questions">
    <li v-for="item in questions" :key="item.id" :data-state="item.state">
      <header>
        <strong>{{ item.asker }}</strong>
        <span>{{ item.private ? t('integrations.questions.privately') : t('integrations.questions.in', { place: item.place_name }) }}</span>
        <time :datetime="item.created_at" :title="new Date(item.created_at).toLocaleString()">{{ fmtRel(new Date(item.created_at)) }}</time>
        <em>{{ t(STATES[item.state]) }}</em>
      </header>
      <p class="p-integration-questions__asked">{{ item.question }}</p>
      <p v-if="item.answer" class="p-integration-questions__answer">{{ item.answer }}</p>
      <p v-else-if="item.state !== 'answering'" class="p-integration-questions__answer is-none">{{ item.reason ?? t('integrations.questions.noAnswer') }}</p>
    </li>
  </ul>
</template>

<style scoped>
.p-integration-questions {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-integration-questions li {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding: 10px 12px;
  border-radius: var(--r-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-integration-questions header {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 4px 8px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-integration-questions strong {
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-integration-questions em {
  margin-left: auto;
  font-style: normal;
  color: var(--fg-subtle);
}

.p-integration-questions li[data-state='refused'] em,
.p-integration-questions li[data-state='failed'] em {
  color: var(--err);
}

.p-integration-questions p {
  margin: 0;
  font-size: 13px;
  line-height: 1.55;
  overflow-wrap: anywhere;
  white-space: pre-wrap;
}

.p-integration-questions__asked {
  color: var(--fg);
}

.p-integration-questions__answer {
  color: var(--fg-muted);
}

.p-integration-questions__answer.is-none {
  color: var(--fg-faint);
}

.p-integration-questions__note {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-integration-questions__note.is-err {
  color: var(--err);
}

.p-integration-questions__loading {
  display: block;
  height: 56px;
  border-radius: var(--r-2);
}
</style>
