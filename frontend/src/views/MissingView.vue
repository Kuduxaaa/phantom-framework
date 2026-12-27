<script setup lang="ts">
/**
 * An address no view answers to: says so and leads back, instead of
 * opening another page as if it had been asked for.
 */

import { useRoute, useRouter } from 'vue-router'
import { t } from '@/i18n'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import { OVERVIEW_PATH } from '@/utils/navItems'

const route = useRoute()
const router = useRouter()
</script>

<template>
  <PMainPanel>
    <PEmptyTorii class="p-missing" as="h1" :title="t('shell.missing.title')" :hint="t('shell.missing.hint', { path: route.path })">
      <template #action>
        <PButton size="sm" variant="secondary" @click="router.push(OVERVIEW_PATH)">{{ t('shell.missing.action') }}</PButton>
      </template>
    </PEmptyTorii>
  </PMainPanel>
</template>

<style scoped>
.p-missing {
  flex: 1;
}
</style>
