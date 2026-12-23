<script setup lang="ts">
/**
 * New report, in two steps: the template (its sections and required
 * details shown), then the findings, title, details, notes to embed and
 * automatic evidence. Creating opens the report. Docked like every
 * creation panel; `template` starts at step two with it chosen, `finding`
 * with that finding picked.
 */

import { watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import type { ReportTemplateName } from '@/api/reportTypes'
import { useNewReportForm } from '@/composables/useNewReportForm'
import { useReportsStore } from '@/stores/reports'
import PReportFindingPick from './PReportFindingPick.vue'
import PReportNewDetails from './PReportNewDetails.vue'
import PReportTemplatePick from './PReportTemplatePick.vue'

interface Props {
  open:     boolean
  template: ReportTemplateName | null
  finding?: number | null
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

const reports = useReportsStore()
const form = useNewReportForm()

watch(() => props.open, (open) => {
  if (open) {
    void reports.loadTemplates()
    form.reset(props.template, props.finding)
  }
})

async function create(): Promise<void> {
  if (await form.submit()) {
    emit('update:open', false)
  }
}
</script>

<template>
  <PComposer
    :open="open"
    title="New report"
    :size="form.step.value === 1 ? 'md' : 'lg'"
    :description="form.step.value === 1 ? 'What are you writing? Every section can be changed later.' : `${form.template.value?.title ?? 'Report'}: choose the findings and name it.`"
    @update:open="(value) => emit('update:open', value)"
  >
    <PReportTemplatePick v-if="form.step.value === 1" v-model="form.templateName.value" :templates="reports.templates" @confirm="form.step.value = 2" />

    <template v-else>
      <PReportFindingPick :form="form" />
      <PReportNewDetails :form="form" />
    </template>

    <p v-if="form.error.value" class="p-report-new__error" role="alert">{{ form.error.value }}</p>

    <template #footer="{ close }">
      <PButton v-if="form.step.value === 2" variant="ghost" size="md" @click="form.step.value = 1">Back</PButton>
      <PButton v-else variant="ghost" size="md" @click="close">Cancel</PButton>

      <PButton v-if="form.step.value === 1" variant="accent" size="md" :disabled="!form.template.value" @click="form.step.value = 2">Continue</PButton>
      <PButton v-else variant="accent" size="md" :disabled="!form.canCreate.value" @click="create">
        {{ form.submitting.value ? 'Creating…' : form.selected.value.size ? `Create with ${form.selected.value.size} ${form.selected.value.size === 1 ? 'finding' : 'findings'}` : 'Create report' }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-report-new__error {
  margin: 0;
  padding: 8px 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  color: var(--err);
  background: var(--sev-critical-bg);
}
</style>
