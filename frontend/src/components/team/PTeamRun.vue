<script setup lang="ts">
/**
 * One goal and the team on it: where they are, what waits for the user,
 * the report, the claims with their verdicts, everybody's work, and what
 * they told each other. The user can speak to one of them or all.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import type { TeamRun, TeamStep } from '@/api/teamTypes'
import PAgentApproval from '@/components/agent/PAgentApproval.vue'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSelect from '@/components/atoms/PSelect.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PProseText from '@/components/molecules/PProseText.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { useTeamStore } from '@/stores/team'
import { useUiStore } from '@/stores/ui'
import { toolLabel } from '@/utils/agent/tools'
import { PHASES, phaseState, stepLine, tokenCount } from '@/utils/team'
import { fmtRel } from '@/utils/time'
import PTeamClaims from './PTeamClaims.vue'
import PTeamFace from './PTeamFace.vue'
import PTeamTalk from './PTeamTalk.vue'

interface Props {
  run: TeamRun
}

const props = defineProps<Props>()

const team = useTeamStore()
const ui = useUiStore()
const router = useRouter()

const open = ref<number | null>(null)
const text = ref<string>('')
const to = ref<string>('everyone')
const busy = ref<boolean>(false)

const running = computed<boolean>(() => props.run.status === 'running')
const names = computed<string[]>(() => [...new Set(team.agents.filter((agent) => props.run.agents.includes(agent.id)).map((agent) => agent.name))])
const line = computed<string>(() => [
  running.value ? `Started ${fmtRel(new Date(props.run.created_at))}` : `Ended ${fmtRel(new Date(props.run.finished_at ?? props.run.created_at))}`,
  `${tokenCount(props.run.tokens)} tokens`,
  props.run.unattended ? 'Does not ask' : '',
].filter(Boolean).join(' · '))

const aside = (step: TeamStep): string => [stepLine(step, toolLabel), step.calls ? `${step.calls} ${step.calls === 1 ? 'call' : 'calls'}` : ''].filter(Boolean).join(' · ')

async function act(work: () => Promise<void>): Promise<void> {
  busy.value = true

  try {
    await work()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

const say = (): Promise<void> => act(async () => {
  if (text.value.trim()) {
    await team.say(props.run.id, text.value.trim(), to.value)
    text.value = ''
  }
})

const remove = (): Promise<void> => act(async () => {
  await team.remove(props.run.id)
  await router.push('/team')
})
</script>

<template>
  <div class="p-page">
    <div class="p-page__body p-mission">
      <div><PBackLink to="/team" label="Team" /></div>

      <header class="p-mission__head">
        <div>
          <h1>{{ run.goal }}</h1>
          <p>{{ line }}</p>
        </div>
        <PButton v-if="running" size="md" :disabled="busy" @click="act(() => team.stop(run.id))"><template #icon><PIcon name="stop" :size="12" /></template>Stop</PButton>
        <PMoreMenu v-else label="More"><DropdownMenuItem @select="remove"><PIcon name="trash" :size="13" /> Delete</DropdownMenuItem></PMoreMenu>
      </header>

      <ol v-if="running" class="p-mission__phases" aria-label="Progress">
        <li v-for="phase in PHASES" :key="phase.id" :class="`is-${phaseState(run, phase.id)}`" :aria-current="phaseState(run, phase.id) === 'now' ? 'step' : undefined"><span />{{ phase.label }}</li>
      </ol>

      <p v-if="run.error" class="p-mission__error" role="alert">{{ run.error }}</p>

      <section v-if="run.approvals.length" class="p-mission__card">
        <h2>Needs a yes from you</h2>
        <PAgentApproval v-for="approval in run.approvals" :key="approval.id" :approval="approval" fallback="" @decide="(decision) => act(() => team.decide(approval.id, decision))" />
      </section>

      <section v-if="run.report" class="p-mission__card p-mission__report"><PProseText :text="run.report" /></section>

      <section v-if="run.claims.length" class="p-mission__card">
        <h2>Claims</h2>
        <PTeamClaims :run="run" />
      </section>

      <section class="p-mission__card">
        <h2>Who did what</h2>
        <ul class="p-mission__steps">
          <li v-for="step in run.steps" :key="step.id">
            <button type="button" :aria-expanded="open === step.id" @click="open = open === step.id ? null : step.id">
              <PTeamFace :icon="step.icon" :working="step.status === 'running'" />
              <span class="p-mission__what"><strong>{{ step.title }}</strong><small>{{ step.agent_name }}</small></span>
              <span class="p-mission__aside" :class="{ 'is-bad': step.status === 'failed' }">{{ aside(step) }}</span>
              <PIcon :name="open === step.id ? 'chevron-up' : 'chevron-down'" :size="13" />
            </button>
            <PTeamTalk v-if="open === step.id" class="p-mission__talk" :conversation-id="step.conversation_id" :error="step.error" />
          </li>
        </ul>
      </section>

      <section v-if="run.messages.length || running" class="p-mission__card">
        <h2>Said along the way</h2>
        <ul v-if="run.messages.length" class="p-mission__said">
          <li v-for="message in run.messages" :key="message.id"><p><b>{{ message.sender }}</b> to {{ message.recipient }}</p><PProseText :text="message.text" /></li>
        </ul>
        <form v-if="running" class="p-mission__say" @submit.prevent="say">
          <PSelect v-model="to" :options="[{ value: 'everyone', label: 'Everyone' }, ...names.map((name) => ({ value: name, label: name }))]" label="To" />
          <input v-model="text" aria-label="Tell the team something" placeholder="Changed your mind? Tell them.">
          <PButton variant="primary" type="submit" :disabled="busy || !text.trim()">Send</PButton>
        </form>
      </section>
    </div>
  </div>
</template>

<style scoped>
.p-mission {
  --page-width: 860px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.p-mission__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 20px;
}

.p-mission__head h1 {
  display: -webkit-box;
  overflow: hidden;
  -webkit-box-orient: vertical;
  -webkit-line-clamp: 4;
  margin: 0;
  font-size: 21px;
  font-weight: 500;
  line-height: 1.35;
  letter-spacing: -0.015em;
  overflow-wrap: anywhere;
}

.p-mission__head p {
  margin: 6px 0 0;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-mission__phases {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 6px;
  margin-block: 4px;
  padding: 0;
  list-style: none;
}

.p-mission__phases li {
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-mission__phases span {
  position: relative;
  display: block;
  height: 3px;
  margin-bottom: 8px;
  overflow: hidden;
  border-radius: 2px;
  background: var(--line);
}

.p-mission__phases .is-done span {
  background: var(--fg);
}

.p-mission__phases .is-now {
  color: var(--fg);
}

.p-mission__phases .is-now span::after {
  content: '';
  position: absolute;
  inset: 0;
  width: 40%;
  border-radius: 2px;
  background: var(--fg);
  animation: p-mission-go 1.6s ease-in-out infinite;
}

@keyframes p-mission-go {
  from { transform: translateX(-100%); }
  to { transform: translateX(250%); }
}

@media (prefers-reduced-motion: reduce) {
  .p-mission__phases .is-now span::after {
    animation: none;
  }
}

.p-mission__error {
  margin-block: 0;
  font-size: 13.5px;
  color: var(--err);
}

.p-mission__card {
  padding: 18px 20px;
  border-radius: 18px;
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-mission__card h2 {
  margin: 0 0 6px;
  font-size: 13px;
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-mission__report {
  padding: 22px 24px;
  background: var(--hover);
  font-size: 14.5px;
  line-height: 1.65;
}

.p-mission__steps,
.p-mission__said {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-mission__steps button {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  min-height: 56px;
  text-align: left;
}

.p-mission__steps button > :deep(svg) {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-mission__what {
  flex: 1;
  min-width: 0;
  display: grid;
  gap: 1px;
}

.p-mission__what strong {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: 14px;
  font-weight: 400;
}

.p-mission__what small,
.p-mission__aside {
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-mission__aside {
  flex-shrink: 0;
  max-width: 45%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-mission__aside.is-bad {
  color: var(--err);
}

.p-mission__talk {
  padding: 4px 0 18px 46px;
}

.p-mission__said li {
  padding: 8px 0;
  font-size: 13.5px;
  line-height: 1.55;
}

.p-mission__said p {
  margin: 0 0 2px;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-mission__said b {
  font-weight: 500;
  color: var(--fg);
}

.p-mission__say {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 8px;
}

.p-mission__say input {
  flex: 1;
  min-width: 0;
  height: 36px;
  padding: 0 12px;
  border: 0;
  border-radius: var(--r-3);
  background: var(--hover);
  font-size: 13.5px;
  color: var(--fg);
  outline: none;
}

.p-mission__say input:focus {
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

@media (max-width: 560px) {
  .p-mission__talk {
    padding-left: 0;
  }

  .p-mission__say {
    flex-wrap: wrap;
  }

  .p-mission__say input {
    order: -1;
    flex-basis: 100%;
  }
}
</style>
