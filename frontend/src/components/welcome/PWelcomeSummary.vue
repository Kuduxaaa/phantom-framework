<script setup lang="ts">
/**
 * The last step of the onboarding: what was set up (language, theme,
 * vault, agent connection), each line a way back to its step, and why
 * finishing failed, if it did.
 */

import { computed } from 'vue'
import { bridgeClients } from '@/composables/useBridgeFlow'
import { useLocale } from '@/composables/useLocale'
import { useTheme } from '@/composables/useTheme'
import type { WelcomeFlow } from '@/composables/useWelcomeFlow'
import { LOCALE_NAMES, t, tn } from '@/i18n'
import type { StepKey } from '@/utils/setup/steps'

interface Props {
  flow: WelcomeFlow
}

const props = defineProps<Props>()

const { locale } = useLocale()
const { preference } = useTheme()

interface Line {
  step:  StepKey
  label: string
  value: string
}

const lines = computed<Line[]>(() => {
  const flow = props.flow
  const agent = flow.agent.value
  const client = agent ? bridgeClients().find((item) => item.key === agent.client)?.title ?? agent.client : ''

  let vault = t('welcome.summary.vaultNone')

  if (flow.created.value) {
    vault = flow.created.value.name
  } else if (flow.existing.value > 0) {
    vault = tn('welcome.summary.vaultExisting', flow.existing.value)
  }

  return [
    { step: 'language', label: t('welcome.summary.language'), value: LOCALE_NAMES[locale.value] },
    { step: 'theme',    label: t('welcome.summary.theme'),    value: t(`settings.theme.${preference.value}`) },
    { step: 'vault',    label: t('welcome.summary.vault'),    value: vault },
    { step: 'agent',    label: t('welcome.summary.agent'),    value: agent ? t('welcome.summary.agentToken', { name: agent.issued.token.name, client }) : t('welcome.summary.agentLater') },
  ]
})
</script>

<template>
  <dl class="p-welcome-summary">
    <div v-for="line in lines" :key="line.step" class="p-welcome-summary__row">
      <dt>{{ line.label }}</dt>
      <dd>
        <button type="button" :disabled="flow.facts.value.busy" @click="flow.visit(line.step)">{{ line.value }}</button>
      </dd>
    </div>
  </dl>

  <p v-if="flow.mode === 'preview'" class="p-welcome-summary__note">{{ t('welcome.summary.previewNote') }}</p>
  <p v-if="flow.error.value" class="p-welcome-summary__error" role="alert">{{ flow.error.value }}</p>
</template>

<style scoped>
.p-welcome-summary {
  display: flex;
  flex-direction: column;
  margin: 0;
  border-radius: var(--r-3);
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-welcome-summary__row {
  display: grid;
  grid-template-columns: 140px minmax(0, 1fr);
  align-items: center;
  gap: 16px;
  min-height: 48px;
  padding: 0 18px;
}

.p-welcome-summary__row + .p-welcome-summary__row {
  box-shadow: inset 0 1px 0 var(--line-soft);
}

.p-welcome-summary dt {
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-welcome-summary dd {
  margin: 0;
  min-width: 0;
}

.p-welcome-summary dd button {
  max-width: 100%;
  overflow: hidden;
  padding: 4px 8px;
  margin-left: -8px;
  border-radius: var(--r-1);
  font-size: var(--t-md);
  color: var(--fg);
  text-align: left;
  text-overflow: ellipsis;
  white-space: nowrap;
  transition: background-color var(--dur-fast) var(--ease);
}

.p-welcome-summary dd button:hover:not(:disabled) {
  background: var(--hover);
}

.p-welcome-summary__note {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-welcome-summary__error {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--err);
}

@media (max-width: 639.98px) {
  .p-welcome-summary__row {
    grid-template-columns: 84px minmax(0, 1fr);
    gap: 10px;
    padding: 8px 14px;
  }

  .p-welcome-summary dd button {
    white-space: normal;
  }
}
</style>
