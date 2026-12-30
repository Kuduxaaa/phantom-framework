<script setup lang="ts">
/**
 * Plans: the operation plans agents have committed, and at `/plans/:id`
 * one of them (`PPlanPage`). Read only; a plan an agent is driving
 * updates as it moves.
 */

import { computed, onMounted, watch } from 'vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PPlanList from '@/components/plans/PPlanList.vue'
import PPlanPage from '@/components/plans/PPlanPage.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { t } from '@/i18n'
import { usePlansStore } from '@/stores/plans'
import { useUiStore } from '@/stores/ui'

const plans = usePlansStore()
const ui = useUiStore()

const { id, open } = useRouteObject('/plans', {
  exists: (planId) => plans.items.some((item) => item.id === planId),
  ready:  () => plans.ready,
})

const detail = computed(() => (id.value !== null && plans.current?.plan.id === id.value ? plans.current : null))

onMounted(() => {
  plans.load().catch(ui.fail)
})

watch([id, () => plans.ready], ([next, ready]) => {
  if (ready) {
    plans.open(next).catch(ui.fail)
  }
}, { immediate: true })
</script>

<template>
  <PMainPanel>
    <PPlanPage v-if="detail" :detail="detail" />

    <div v-else-if="plans.ready && id === null && plans.items.length" class="p-page">
      <div class="p-page__body">
        <PPageHead :title="t('plans.title')" :hint="t('plans.hint')" />
        <PPlanList :plans="plans.items" @open="open" />
      </div>
    </div>

    <PEmptyTorii v-else-if="plans.ready && id === null" as="h1" :title="t('plans.empty')" :hint="t('plans.emptyHint')" />
    <div v-else class="p-page" role="status" aria-busy="true" :aria-label="t('common.states.loading')" />
  </PMainPanel>
</template>
