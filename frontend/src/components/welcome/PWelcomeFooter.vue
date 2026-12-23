<script setup lang="ts">
/**
 * The footer of the onboarding: the keyboard hints on the left, Back,
 * Skip for now (while connecting an agent) and the step's primary action
 * on the right (Continue, Skip, Connect, Create token, Open Phantom),
 * named by `utils/setup/steps.ts`.
 */

import { computed } from 'vue'
import { Translation as I18nT } from 'vue-i18n'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PKbd from '@/components/atoms/PKbd.vue'
import type { WelcomeFlow } from '@/composables/useWelcomeFlow'
import { t } from '@/i18n'

interface Props {
  flow: WelcomeFlow
}

const props = defineProps<Props>()

const label = computed<string>(() => {
  const flow = props.flow

  if (flow.vault.submitting.value || flow.bridge.saving.value || flow.model.saving.value) {
    return t('welcome.actions.creating')
  }

  switch (flow.action.value) {
    case 'createVault':
      return t('welcome.actions.createVault')
    case 'skipVault':
      return t('welcome.actions.skipVault')
    case 'later':
      return t('welcome.actions.later')
    case 'connect':
      return t('welcome.actions.connect')
    case 'createToken':
      return t('welcome.actions.createToken')
    case 'open':
      return flow.opening.value ? t('welcome.actions.opening') : t('welcome.actions.open')
    default:
      return t('common.actions.continue')
  }
})

const quiet = computed<boolean>(() => ['skipVault', 'later'].includes(props.flow.action.value))
</script>

<template>
  <footer class="p-welcome-footer">
    <div class="p-welcome-footer__keys" aria-hidden="true">
      <I18nT v-if="flow.action.value !== 'later'" keypath="welcome.keys.enter" tag="span" scope="global"><template #key><PKbd>Enter</PKbd></template></I18nT>
      <I18nT v-if="flow.backable.value" keypath="welcome.keys.back" tag="span" scope="global"><template #key><PKbd>Esc</PKbd></template></I18nT>
    </div>

    <div class="p-welcome-footer__actions">
      <PButton v-if="flow.backable.value" variant="ghost" size="md" @click="flow.back()">{{ t('common.actions.back') }}</PButton>
      <PButton v-if="['connect', 'createToken'].includes(flow.action.value)" variant="ghost" size="md" :disabled="flow.facts.value.busy" @click="flow.finish()">{{ t('welcome.actions.later') }}</PButton>
      <PButton :variant="quiet ? 'secondary' : 'accent'" size="md" :disabled="!flow.ready.value" @click="flow.primary()">
        {{ label }}
        <PIcon v-if="!quiet" name="arrow-right" :size="14" />
      </PButton>
    </div>
  </footer>
</template>

<style scoped>
.p-welcome-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}

.p-welcome-footer__keys {
  display: flex;
  align-items: center;
  gap: 16px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-welcome-footer__keys span {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.p-welcome-footer__actions {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}

@media (max-width: 899.98px) {
  .p-welcome-footer__keys {
    display: none;
  }

  .p-welcome-footer__actions {
    flex: 1;
    justify-content: flex-end;
    flex-wrap: wrap;
  }
}
</style>
