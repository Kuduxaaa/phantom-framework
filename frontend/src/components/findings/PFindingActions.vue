<script setup lang="ts">
/**
 * What is always in sight under a finding: its status and confidence,
 * ask the agent, and its one next step: mark it validated, then write its
 * report.
 * For script injection, the menu opens the address in the research
 * browser to see the code run. Re-test (its request sent again), a new
 * scan, mark reported and delete, confirmed in place, are in the ⋯ menu.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PAskAgent from '@/components/agent/PAskAgent.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { driveApi } from '@/api/resources'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Finding } from '@/types'
import { CONFIDENCES, confidenceLabel } from '@/utils/findingView'
import { FINDING_STATUSES, enumLabel } from '@/utils/menus/finding'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

const props = defineProps<Props>()

const router = useRouter()

const validated = computed<boolean>(() => props.finding.status === 'VALIDATED')
const open = computed<boolean>(() => ['SUSPECTED', 'NEW', 'TRIAGING', 'REOPENED'].includes(props.finding.status))

const statuses = computed(() => FINDING_STATUSES.map((value) => ({ value, label: enumLabel(value) })))
const confidences = computed(() => CONFIDENCES.map((value) => ({ value, label: confidenceLabel(value) })))

const ui = useUiStore()
const workspace = useWorkspaceStore()
const proving = ref<boolean>(false)

const provable = computed<boolean>(() => props.finding.cwe_id === 'CWE-79' && /^https?:/.test(props.finding.affected_url))

function setConfidence(value: string): void {
  const confidence = value as Finding['confidence']

  void props.state.patch({ confidence }, t('findings.read.confidenceSaved', { value: confidenceLabel(confidence) }))
}

async function prove(): Promise<void> {
  if (!workspace.ready || proving.value) {
    return
  }

  proving.value = true
  ui.notify(t('findings.act.proving'))

  try {
    const proof = await driveApi.prove(props.finding.id)

    ui.notify(proof.proven ? t('findings.act.proven', { message: proof.message }) : proof.message)
  } catch (error) {
    ui.fail(error)
  } finally {
    proving.value = false
  }
}

function write(): void {
  void router.push({ name: 'reports', query: { finding: String(props.finding.id) } })
}
</script>

<template>
  <footer class="p-finding-actions">
    <Transition name="p-finding-actions-swap" mode="out-in">
      <div v-if="state.confirmingDelete.value" key="confirm" class="p-finding-actions__row">
        <span class="p-finding-actions__confirm">{{ t('findings.act.ask') }}</span>
        <PButton variant="ghost" :disabled="state.busy.value" @click="state.confirmingDelete.value = false">{{ t('common.actions.keep') }}</PButton>
        <button type="button" class="p-finding-actions__danger" :disabled="state.busy.value" @click="state.remove">{{ t('common.actions.delete') }}</button>
      </div>

      <div v-else key="actions" class="p-finding-actions__row">
        <div class="p-finding-actions__triage" role="group" :aria-label="t('findings.read.triage')">
          <label :title="t('findings.read.status')">
            <span class="sr-only">{{ t('findings.read.status') }}</span>
            <PSelect :model-value="finding.status" :options="statuses" :disabled="state.busy.value" @update:model-value="state.setStatus" />
          </label>
          <label :title="t('findings.read.confidence')">
            <span class="sr-only">{{ t('findings.read.confidence') }}</span>
            <PSelect :model-value="finding.confidence" :options="confidences" :disabled="state.busy.value" @update:model-value="setConfidence" />
          </label>
        </div>

        <div class="p-finding-actions__next">
          <PAskAgent kind="finding" :id="finding.id" :label="finding.title" />

          <PMoreMenu>
            <DropdownMenuItem :disabled="state.retesting.value" @select="state.retest">{{ t('findings.act.retest') }}</DropdownMenuItem>
            <DropdownMenuItem @select="state.rescan">{{ t('findings.act.rescan') }}</DropdownMenuItem>
            <DropdownMenuItem v-if="provable" :disabled="proving" @select="prove">{{ t('findings.act.prove') }}</DropdownMenuItem>
            <DropdownMenuItem v-if="!validated" @select="write">{{ t('findings.act.writeReportEll') }}</DropdownMenuItem>
            <DropdownMenuItem v-if="finding.status !== 'REPORTED'" @select="state.patch({ status: 'REPORTED' }, t('findings.act.reported'))">{{ t('findings.act.markReported') }}</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem variant="destructive" @select="state.confirmingDelete.value = true">{{ t('findings.act.remove') }}</DropdownMenuItem>
          </PMoreMenu>

          <PButton v-if="validated" variant="primary" :disabled="state.busy.value" @click="write">{{ t('findings.act.writeReport') }}</PButton>
          <PButton v-else-if="open" variant="primary" :disabled="state.busy.value" :title="t('findings.act.validateHint')" @click="state.patch({ status: 'VALIDATED' }, t('findings.act.validated'))">{{ t('findings.act.validate') }}</PButton>
        </div>
      </div>
    </Transition>
  </footer>
</template>

<style scoped>
.p-finding-actions {
  flex-shrink: 0;
  padding: 10px 24px 10px 20px;
  box-shadow: inset 0 1px 0 var(--line);
}

.p-finding-actions__row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.p-finding-actions__triage {
  display: flex;
  flex: 1 1 188px;
  gap: 2px;
}

.p-finding-actions__triage label {
  flex: 0 1 auto;
  min-width: 0;
}

.p-finding-actions__triage :deep(.p-select) {
  width: 100%;
}

.p-finding-actions__triage :deep(select) {
  border-color: transparent;
  background: transparent;
  text-overflow: ellipsis;
  field-sizing: content;
}

.p-finding-actions__triage :deep(select:hover) {
  background: var(--hover);
}

.p-finding-actions__triage :deep(option) {
  background: var(--surface-2);
}

.p-finding-actions__next {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-left: auto;
}

.p-finding-actions__confirm {
  flex: 1;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-finding-actions__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-finding-actions__danger:hover:not(:disabled) {
  background: var(--danger-solid-hover);
}

.p-finding-actions-swap-enter-active,
.p-finding-actions-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-finding-actions-swap-enter-from,
.p-finding-actions-swap-leave-to {
  opacity: 0;
  transform: translateY(4px);
}

@container finding (max-width: 480px) {
  .p-finding-actions {
    padding-inline: 16px;
  }

  .p-finding-actions__triage {
    flex-basis: 100%;
  }

  .p-finding-actions__triage label {
    flex: 1;
  }
}
</style>
