<script setup lang="ts">
/**
 * A finding's remediation deadline and risk acceptance
 * (`docs/guides/findings.md`, Remediation): the due date (set from the
 * severity when the finding is validated, changeable here) with an
 * overdue mark, and either the acceptance in force (who approved it, why,
 * until when, Revoke) or the form to accept the risk until a date within
 * a year, with a reason and an approver.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PInput from '@/components/atoms/PInput.vue'
import PTextarea from '@/components/atoms/PTextarea.vue'
import type { FindingInspectorState } from '@/composables/useFindingInspector'
import { useFindingsStore } from '@/stores/findings'
import { useUiStore } from '@/stores/ui'
import type { Finding } from '@/types'
import { acceptanceLimit, isoDay } from '@/utils/remediation'

interface Props {
  finding: Finding
  state:   FindingInspectorState
}

const props = defineProps<Props>()

const findings = useFindingsStore()
const ui = useUiStore()

const accepting = ref<boolean>(false)
const reason = ref<string>('')
const approver = ref<string>('')
const until = ref<string>(isoDay(30))
const busy = ref<boolean>(false)

const ready = computed<boolean>(() => reason.value.trim().length >= 10 && approver.value.trim().length > 0 && until.value > isoDay(0) && until.value <= acceptanceLimit())

async function setDue(event: Event): Promise<void> {
  const value = (event.target as HTMLInputElement).value

  await props.state.patch({ remediation_due: value || null }, value ? 'Due date saved' : 'Due date cleared')
}

async function accept(): Promise<void> {
  busy.value = true

  try {
    await findings.risk(props.finding.id, { reason: reason.value.trim(), approved_by: approver.value.trim(), until: until.value })
    ui.notify(`Risk accepted until ${until.value}`)
    accepting.value = false
    reason.value = ''
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

async function revoke(): Promise<void> {
  try {
    await findings.risk(props.finding.id, null)
    ui.notify('Risk acceptance revoked')
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <section class="p-remediation">
    <h3>Remediation</h3>

    <label class="p-remediation__due">
      <span>Due</span>
      <input type="date" :value="finding.remediation_due ?? ''" aria-label="Remediation due date" @change="setDue" />
      <strong v-if="finding.overdue" class="p-remediation__overdue">Overdue</strong>
      <span v-else-if="!finding.remediation_due" class="p-remediation__hint">Set when the finding is validated, from its severity</span>
    </label>

    <div v-if="finding.risk_accepted" class="p-remediation__accepted" role="status">
      <p><strong>Risk accepted</strong> until {{ finding.risk_accepted_until }} by {{ finding.risk_accepted_by }}</p>
      <p class="p-remediation__reason">{{ finding.risk_accepted_reason }}</p>
      <PButton size="sm" variant="ghost" @click="revoke">Revoke</PButton>
    </div>

    <p v-else-if="finding.risk_accepted_until" class="p-remediation__lapsed">The risk acceptance by {{ finding.risk_accepted_by }} ended on {{ finding.risk_accepted_until }}.</p>

    <form v-if="!finding.risk_accepted && accepting" class="p-remediation__form" @submit.prevent="accept">
      <PTextarea v-model="reason" placeholder="Why the risk is accepted, and what limits it (at least 10 characters)" :rows="3" />
      <div class="p-remediation__row">
        <PInput v-model="approver" placeholder="Approved by" />
        <input v-model="until" type="date" :min="isoDay(1)" :max="acceptanceLimit()" aria-label="Accepted until" />
      </div>
      <div class="p-remediation__row">
        <PButton type="button" size="sm" variant="ghost" @click="accepting = false">Cancel</PButton>
        <PButton type="submit" size="sm" :disabled="!ready || busy">Accept risk</PButton>
      </div>
    </form>

    <PButton v-else-if="!finding.risk_accepted" size="sm" variant="ghost" @click="accepting = true">Accept risk…</PButton>
  </section>
</template>

<style scoped>
.p-remediation {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 10px;
}

.p-remediation h3 {
  margin: 0;
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-remediation__due {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 12.5px;
  color: var(--fg-muted);
}

.p-remediation input[type='date'] {
  height: 28px;
  padding: 0 8px;
  border-radius: var(--r-2);
  font: inherit;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--fg);
  background: var(--bg-sunken);
}

.p-remediation__overdue {
  padding: 1px 8px;
  border-radius: var(--r-1);
  font-size: 11px;
  font-weight: 500;
  color: var(--danger-text, var(--fg));
  box-shadow: inset 0 0 0 1px currentColor;
}

.p-remediation__hint,
.p-remediation__lapsed {
  margin: 0;
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-remediation__accepted {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  width: 100%;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--surface-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-remediation__accepted p {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg);
}

.p-remediation__reason {
  color: var(--fg-muted) !important;
  white-space: pre-wrap;
}

.p-remediation__form {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}

.p-remediation__row {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
