<script setup lang="ts">
/**
 * The First-run setup card of Settings → Appearance: opens the
 * onboarding again (`/welcome?again=1`). Nothing the user already has
 * is changed; the workspace step is optional while workspaces exist.
 */

import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { t } from '@/i18n'
import { WELCOME_PATH } from '@/utils/setup/guard'

const router = useRouter()

/**
 * Open the onboarding.
 */
function runAgain(): void {
  void router.push({ path: WELCOME_PATH, query: { again: '1' } })
}
</script>

<template>
  <PSettingsCard icon="refresh" :title="t('settings.setup.title')" :text="t('settings.setup.text')">
    <div>
      <PButton variant="secondary" size="md" @click="runAgain">
        {{ t('settings.setup.action') }}
        <PIcon name="arrow-right" :size="14" />
      </PButton>
    </div>
  </PSettingsCard>
</template>
