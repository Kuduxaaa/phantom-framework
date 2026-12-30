<script setup lang="ts">
/**
 * One operation plan, read only: how far it got, what is ready to be
 * dispatched, every objective with its status and outcome, and the
 * attack paths its findings compose.
 */

import { computed } from 'vue'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PFactStrip, { type Fact } from '@/components/molecules/PFactStrip.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import type { ObjectiveStatus, PlanObjective, PlanState } from '@/api/planTypes'
import { t, tn, type MessageKey } from '@/i18n'
import type { PlanDetail } from '@/stores/plans'
import type { Severity } from '@/types'

interface Props {
  detail: PlanDetail
}

const props = defineProps<Props>()

const plan = computed(() => props.detail.plan)
const progress = computed(() => props.detail.progress)
const objectives = computed<PlanObjective[]>(() => plan.value.objectives ?? [])
const ready = computed(() => props.detail.frontier.ready ?? [])
const paths = computed(() => props.detail.paths.paths ?? [])

const titles = computed<Record<string, string>>(() => Object.fromEntries(objectives.value.map((objective) => [objective.key, objective.title])))

const reasons = computed<Record<string, string>>(() => Object.fromEntries((progress.value.blockers ?? []).map((blocker) => [blocker.objective, blocker.reason])))

const line = computed<string>(() => {
  const state = t(`plans.state.${progress.value.state as PlanState}` as MessageKey)

  return `${state} · ${t('plans.revision', { n: plan.value.revision })}`
})

const facts = computed<Fact[]>(() => [
  { label: t('plans.facts.objectives'), value: String(progress.value.total) },
  { label: t('plans.facts.completed'), value: String(progress.value.completed), hint: t('plans.facts.proven', { n: progress.value.proven }) },
  { label: t('plans.facts.active'), value: String(progress.value.active) },
  { label: t('plans.facts.ready'), value: String((progress.value.ready ?? []).length) },
  { label: t('plans.facts.blocked'), value: String(progress.value.blocked) },
  { label: t('plans.facts.severity'), value: progress.value.severity ? sentence(progress.value.severity) : t('plans.facts.none') },
])

/**
 * A lower-case word with its first letter raised.
 */
function sentence(word: string): string {
  return word.charAt(0).toUpperCase() + word.slice(1)
}

/**
 * A phase or tactic id (`initial-access`) as words.
 */
function phase(id: string): string {
  return sentence(id.replace(/-/g, ' '))
}

/**
 * The names of the objectives that keys point at.
 */
function named(keys: string[]): string {
  return keys.map((key) => titles.value[key] ?? key).join(', ')
}

/**
 * The status of an objective in words.
 */
function statusOf(status: ObjectiveStatus): string {
  return t(`plans.status.${status}` as MessageKey)
}

/**
 * What an objective waits for or why it stands still, if anything.
 */
function note(objective: PlanObjective): string | null {
  if (objective.status === 'completed' || objective.status === 'cancelled') {
    return null
  }

  return objective.blocked_reason ?? reasons.value[objective.key] ?? (objective.blocked_by?.length ? t('plans.graph.needs', { list: named(objective.blocked_by) }) : null)
}
</script>

<template>
  <div class="p-page">
    <div class="p-page__body">
      <PBackLink to="/plans" :label="t('plans.title')" />

      <PPageHead :title="plan.goal || t('plans.unnamed', { id: plan.id })" :hint="line" />

      <PFactStrip :facts="facts" />

      <section class="p-plan__section">
        <h2>{{ t('plans.ready.title') }}</h2>
        <p class="p-plan__hint">{{ t('plans.ready.hint') }}</p>

        <ul v-if="ready.length" class="p-plan__rows">
          <li v-for="brief in ready" :key="brief.objective">
            <span class="p-plan__name">{{ brief.title }}</span>
            <span v-if="brief.phase" class="p-plan__phase">{{ phase(brief.phase) }}</span>
            <span class="p-plan__note">
              <template v-if="Object.keys(brief.inputs ?? {}).length">{{ tn('plans.ready.inputs', Object.keys(brief.inputs ?? {}).length) }}</template>
              <template v-if="Object.keys(brief.inputs ?? {}).length && brief.produces?.length"> · </template>
              <template v-if="brief.produces?.length">{{ t('plans.ready.produces', { list: brief.produces.join(', ') }) }}</template>
            </span>
          </li>
        </ul>
        <p v-else class="p-plan__none">{{ t('plans.ready.none') }}</p>
      </section>

      <section class="p-plan__section">
        <h2>{{ t('plans.graph.title') }}</h2>

        <ul class="p-plan__rows">
          <li v-for="objective in objectives" :key="objective.key" :class="`is-${objective.status}`">
            <span class="p-plan__mark">
              <PRunningPulse v-if="objective.status === 'active'" />
              <i v-else aria-hidden="true" />
            </span>
            <span class="p-plan__name">{{ objective.title }}</span>
            <span v-if="objective.phase" class="p-plan__phase">{{ phase(objective.phase) }}</span>
            <span v-if="note(objective)" class="p-plan__note">{{ note(objective) }}</span>
            <span class="p-plan__end">
              <template v-if="objective.outcome">
                <PSeverityMark v-if="objective.severity" :level="objective.severity as Lowercase<Severity>" />
                {{ t(`plans.outcome.${objective.outcome}` as MessageKey) }}
              </template>
              <template v-else>{{ statusOf(objective.status) }}</template>
            </span>
          </li>
        </ul>
      </section>

      <section class="p-plan__section">
        <h2>{{ t('plans.paths.title') }}</h2>
        <p class="p-plan__hint">{{ t('plans.paths.hint') }}</p>

        <template v-if="paths.length">
          <p v-if="detail.paths.reach?.first && detail.paths.reach.last" class="p-plan__reach">
            {{ t('plans.paths.reach', { first: detail.paths.reach.first, last: detail.paths.reach.last }) }}
            {{ detail.paths.reach.complete ? t('plans.paths.complete') : t('plans.paths.partial') }}
          </p>

          <article v-for="path in paths" :key="path.terminal + path.length" class="p-plan__path">
            <header>
              <PSeverityMark v-if="path.severity" :level="path.severity as Lowercase<Severity>" />
              <strong>{{ titles[path.terminal] ?? path.terminal }}</strong>
              <span>{{ tn('plans.paths.steps', path.length) }}</span>
            </header>

            <ol>
              <li v-for="link in path.links" :key="link.objective">
                <span class="p-plan__name">{{ link.title }}</span>
                <span v-if="link.tactic" class="p-plan__phase">{{ phase(link.tactic) }}</span>
                <span v-if="link.via_facts?.length" class="p-plan__note">{{ t('plans.paths.via', { list: link.via_facts.join(', ') }) }}</span>
                <code class="p-plan__evidence">{{ link.evidence_path }}</code>
              </li>
            </ol>
          </article>
        </template>
        <p v-else class="p-plan__none">{{ t('plans.paths.none') }}</p>
      </section>
    </div>
  </div>
</template>

<style scoped>
.p-plan__section {
  margin-top: 12px;
}

.p-plan__section h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-plan__hint,
.p-plan__none,
.p-plan__reach {
  margin: 4px 0 0;
  font-size: 13px;
  line-height: 1.5;
  color: var(--fg-subtle);
}

.p-plan__none {
  margin-top: 10px;
  color: var(--fg-faint);
}

.p-plan__reach {
  margin-top: 10px;
  color: var(--fg-muted);
}

.p-plan__rows,
.p-plan__path ol {
  margin: 10px 0 0;
  padding: 0;
  list-style: none;
  border-top: 1px solid var(--line-soft);
}

.p-plan__rows li,
.p-plan__path li {
  display: flex;
  align-items: center;
  gap: 12px;
  min-height: 38px;
  padding: 6px 0;
  border-bottom: 1px solid var(--line-soft);
  font-size: 13px;
  font-variant-numeric: tabular-nums;
}

.p-plan__mark {
  display: grid;
  flex-shrink: 0;
  place-items: center;
  width: 12px;
}

.p-plan__mark i {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--fg-faint);
}

.is-completed .p-plan__mark i {
  background: var(--ok);
}

.is-blocked .p-plan__mark i {
  background: var(--warn);
}

.is-cancelled .p-plan__name {
  color: var(--fg-faint);
}

.p-plan__name {
  overflow: hidden;
  flex-shrink: 0;
  max-width: 46%;
  color: var(--fg);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-plan__phase {
  flex-shrink: 0;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-plan__note {
  overflow: hidden;
  flex: 1;
  min-width: 0;
  color: var(--fg-subtle);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-plan__end {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  gap: 8px;
  margin-left: auto;
  color: var(--fg-muted);
  white-space: nowrap;
}

.p-plan__path {
  margin-top: 16px;
}

.p-plan__path header {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
}

.p-plan__path header strong {
  font-weight: 500;
  color: var(--fg);
}

.p-plan__path header span {
  color: var(--fg-faint);
}

.p-plan__evidence {
  overflow: hidden;
  flex-shrink: 1;
  min-width: 0;
  margin-left: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--fg-faint);
  text-overflow: ellipsis;
  white-space: nowrap;
}

@media (max-width: 639.98px) {
  .p-plan__phase,
  .p-plan__note,
  .p-plan__evidence {
    display: none;
  }

  .p-plan__name {
    max-width: none;
    flex: 1;
  }
}
</style>
