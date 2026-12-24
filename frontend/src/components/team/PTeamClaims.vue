<script setup lang="ts">
/**
 * What the researchers claim and what the check made of it. A claim opens
 * to its steps, its evidence and the verifier's reason; one that is worth
 * keeping becomes a finding.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { TeamClaim, TeamRun } from '@/api/teamTypes'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PProseText from '@/components/molecules/PProseText.vue'
import { useTeamStore } from '@/stores/team'
import { useUiStore } from '@/stores/ui'
import { VERDICTS } from '@/utils/team'

interface Props {
  run: TeamRun
}

const props = defineProps<Props>()

const team = useTeamStore()
const ui = useUiStore()
const router = useRouter()

const open = ref<number | null>(null)
const busy = ref<boolean>(false)

const ORDER: TeamClaim['state'][] = ['confirmed', 'inconclusive', 'open', 'refuted']

const claims = computed(() => [...props.run.claims].sort((left, right) => ORDER.indexOf(left.state) - ORDER.indexOf(right.state)))

function checker(claim: TeamClaim): string {
  return props.run.steps.find((step) => step.id === claim.verified_by)?.agent_name ?? 'The check'
}

const refs = (claim: TeamClaim): string => [...claim.evidence, ...claim.verdict_evidence].filter((item, place, all) => all.findIndex((other) => other.kind === item.kind && other.id === item.id) === place).map((item) => `[[${item.kind}:${item.id}]]`).join(' ')

async function record(claim: TeamClaim): Promise<void> {
  if (claim.finding_id !== null) {
    void router.push({ path: '/findings', query: { finding: String(claim.finding_id) } })

    return
  }

  busy.value = true

  try {
    await team.record(props.run.id, claim.id)
    ui.notify('Recorded as a finding')
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <ul class="p-claims">
    <li v-for="claim in claims" :key="claim.id" :class="`is-${claim.state}`">
      <button type="button" class="p-claims__head" :aria-expanded="open === claim.id" @click="open = open === claim.id ? null : claim.id">
        <PSeverityMark :level="claim.severity" />
        <span class="p-claims__title">{{ claim.title }}</span>
        <span class="p-claims__verdict"><PIcon v-if="claim.state === 'confirmed' || claim.state === 'refuted'" :name="claim.state === 'confirmed' ? 'check' : 'close'" :size="13" />{{ VERDICTS[claim.state] }}</span>
      </button>

      <div v-if="open === claim.id" class="p-claims__more">
        <PProseText :text="claim.detail" />
        <section><h4>How to repeat it</h4><PProseText :text="claim.steps" /></section>
        <section v-if="claim.reason"><h4>{{ checker(claim) }} says</h4><PProseText :text="claim.reason" /></section>
        <section><h4>Evidence</h4><PProseText :text="refs(claim)" /></section>
        <PButton v-if="claim.state !== 'refuted'" :disabled="busy" @click="record(claim)">{{ claim.finding_id === null ? 'Record as a finding' : 'Open the finding' }}</PButton>
      </div>
    </li>
  </ul>
</template>

<style scoped>
.p-claims {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-claims li + li {
  box-shadow: inset 0 1px 0 var(--line);
}

.p-claims__head {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  min-height: 48px;
  padding: 8px 0;
  text-align: left;
}

.p-claims__title {
  flex: 1;
  min-width: 0;
  font-size: 14px;
  line-height: 1.4;
}

.p-claims__verdict {
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.is-confirmed .p-claims__verdict {
  color: var(--ok);
}

.is-refuted .p-claims__title {
  color: var(--fg-faint);
  text-decoration: line-through;
}

.p-claims__more {
  display: grid;
  justify-items: start;
  gap: 16px;
  padding: 4px 0 20px 26px;
  font-size: 13.5px;
  line-height: 1.6;
}

.p-claims__more > * {
  min-width: 0;
  max-width: 100%;
}

.p-claims__more h4 {
  margin: 0 0 4px;
  font-size: 12.5px;
  font-weight: 400;
  color: var(--fg-faint);
}
</style>
