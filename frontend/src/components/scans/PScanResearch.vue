<script setup lang="ts">
/**
 * What a scan's research thought and did. On top what it is doing now and
 * why; under it the hypotheses, each below the one that led to it, with
 * its verdict. A hypothesis opens to its reason, what would prove or
 * disprove it, every request made for it and the evidence. While the scan
 * runs the user can choose what comes next, leave something out, or say
 * something.
 */

import { computed, ref } from 'vue'
import { RouterLink } from 'vue-router'
import type { ExpectCheck, Hypothesis, Proof, ProofRequest } from '@/api/researchTypes'
import PAgentRefChip from '@/components/agent/PAgentRefChip.vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PRunningPulse from '@/components/atoms/PRunningPulse.vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import type { ScanResearchState } from '@/composables/useScanResearch'
import { t } from '@/i18n'
import { doingNow, hypothesisRows, toldResearch, shownState, stepsOf, plainRefs } from '@/utils/scanResearch'

interface Props {
  research: ScanResearchState
}

const props = defineProps<Props>()

const open = ref<number | null>(null)
const text = ref<string>('')

const data = computed(() => props.research.data.value!)
const live = computed<boolean>(() => data.value.live)
const rows = computed(() => hypothesisRows(data.value.hypotheses))
const now = computed(() => doingNow(data.value))
const said = computed(() => toldResearch(data.value))
const usage = computed<string>(() => t('scans.research.usage', { requests: data.value.requests.toLocaleString(), limit: data.value.max_requests.toLocaleString(), tokens: data.value.tokens.toLocaleString() }))

const named = (id: number): string => data.value.hypotheses.find((item) => item.id === id)?.statement ?? `#${id}`

const refs = (item: Hypothesis) => [...item.basis, ...item.evidence].filter((ref, place, all) => all.findIndex((other) => other.kind === ref.kind && other.id === ref.id) === place)

function expectSummary(check: ExpectCheck): string {
  const label = t(`scans.research.proof.types.${check.type}`)
  let values = ''

  if (check.type === 'word' && check.words.length) {
    values = check.words.join(', ')
  } else if (check.type === 'status' && check.status.length) {
    values = check.status.join(', ')
  } else if (check.type === 'regex' && check.regex.length) {
    values = check.regex.join(', ')
  } else if (check.type === 'size' && check.size.length) {
    values = check.size.join(', ')
  } else if (check.type === 'dsl' && check.dsl.length) {
    values = check.dsl.join(', ')
  } else if (check.type === 'callback' && check.callback) {
    values = check.callback
  }

  const inverted = check.negative ? ` (${t('scans.research.proof.negative')})` : ''
  const part = check.part && check.part !== 'body' ? ` [${check.part}]` : ''

  return `${label}: ${values}${part}${inverted}`
}

/** Who sent a request of a proof: two may differ in nothing else. */
function sentAs(request: ProofRequest): string {
  if (request.account === 'scan' || request.account === 'none') {
    return t(`scans.research.proof.sentAs.${request.account}`)
  }

  return t('scans.research.proof.sentAs.other', { name: request.account_name ?? `#${request.account}` })
}

async function say(): Promise<void> {
  if (text.value.trim() && await props.research.say(text.value.trim())) {
    text.value = ''
  }
}
</script>

<template>
  <section class="p-research">
    <header>
      <div v-if="now" class="p-research__now" aria-live="polite">
        <PRunningPulse />
        <p><strong>{{ now.item ? plainRefs(now.item.statement) : t('scans.research.looking') }}</strong><span v-if="now.step">{{ plainRefs(now.step.why) }}</span></p>
      </div>
      <div v-if="data.objective" class="p-research__objective">
        <small>{{ t('scans.research.objective') }}: {{ data.objective }}</small>
      </div>
      <small>{{ usage }}</small>
    </header>

    <ol v-if="rows.length">
      <li v-for="{ item, level } in rows" :key="item.id" :class="`is-${shownState(item, live)}`" :style="{ '--level': level }">
        <button type="button" class="p-research__row" :aria-expanded="open === item.id" @click="open = open === item.id ? null : item.id">
          <PSeverityMark :level="item.severity" />
          <span class="p-research__statement">{{ item.statement }}</span>
          <span class="p-research__state">
            <PRunningPulse v-if="item.state === 'testing' || item.state === 'checking'" />
            <PIcon v-else-if="item.state === 'confirmed'" name="check" :size="13" />
            {{ t(`scans.research.state.${shownState(item, live)}`) }}
          </span>
          <PIcon :name="open === item.id ? 'chevron-up' : 'chevron-down'" :size="13" />
        </button>

        <div v-if="open === item.id" class="p-research__more">
          <dl>
            <template v-if="item.causes.length">
              <dt>{{ t('scans.research.from') }}</dt>
              <dd><button v-for="cause in item.causes" :key="cause.hypothesis_id" type="button" class="p-research__cause" @click="open = cause.hypothesis_id">{{ t(`scans.research.${cause.relation}`) }} “{{ named(cause.hypothesis_id) }}”</button></dd>
            </template>
            <dt>{{ t('scans.research.because') }}</dt><dd>{{ item.because }}</dd>
            <dt>{{ t('scans.research.confirmIf') }}</dt><dd>{{ item.confirm_if }}</dd>
            <dt>{{ t('scans.research.refuteIf') }}</dt><dd>{{ item.refute_if }}</dd>
            <template v-if="item.url"><dt>{{ t('scans.research.address') }}</dt><dd><code class="p-research__proof-line">{{ plainRefs(item.url) }}</code></dd></template>
            <template v-if="item.priority"><dt>{{ t('scans.research.priority') }}</dt><dd>{{ item.priority }}</dd></template>
            <template v-if="item.question"><dt>{{ t('scans.research.asked') }}</dt><dd>{{ item.question }}</dd></template>
            <template v-if="item.answer"><dt>{{ t('scans.research.answered') }}</dt><dd>{{ item.answer }}</dd></template>
            <template v-if="item.reason"><dt>{{ t('scans.research.verdict') }}</dt><dd>{{ item.reason }}</dd></template>
            <template v-if="refs(item).length">
              <dt>{{ t('scans.research.evidence') }}</dt>
              <dd class="p-research__refs"><PAgentRefChip v-for="ref in refs(item)" :key="`${ref.kind}:${ref.id}`" :item="ref" /></dd>
            </template>
          </dl>

          <template v-if="item.proof">
            <div class="p-research__proof">
              <h4>{{ t('scans.research.proof.title') }}</h4>
              <dl>
                <template v-if="item.proof.steps.length">
                  <dt>{{ t('scans.research.proof.steps') }}</dt>
                  <dd>
                    <ol class="p-research__proof-steps">
                      <li v-for="(step, index) in item.proof.steps" :key="index">
                        <code class="p-research__proof-line">{{ step.request.method }} {{ plainRefs(step.request.url) }}</code><small v-if="step.request.account">{{ sentAs(step.request) }}</small>
                        <span v-if="step.request.status_code" class="tok-status" :class="`tok-status-${String(step.request.status_code)[0]}`">{{ step.request.status_code }}</span>
                        <code v-if="step.request.headers" class="p-research__proof-headers">{{ plainRefs(step.request.headers) }}</code>
                        <code v-if="step.request.body" class="p-research__proof-body">{{ plainRefs(step.request.body) }}</code>
                        <ul v-if="step.extractors.length" class="p-research__extractors">
                          <li v-for="ext in step.extractors" :key="ext.name"><code>→ {{ ext.name }}</code> <small>{{ t(`scans.research.proof.extractorTypes.${ext.type}`) }}: {{ ext.type === 'regex' ? ext.regex.join(', ') : ext.type === 'header' ? ext.header : ext.json_path.join(', ') }}</small></li>
                        </ul>
                      </li>
                    </ol>
                  </dd>
                </template>
                <dt>{{ t('scans.research.proof.request') }}</dt>
                <dd><code class="p-research__proof-line">{{ item.proof.request.method }} {{ plainRefs(item.proof.request.url) }}</code><small v-if="item.proof.request.account">{{ sentAs(item.proof.request) }}</small><span v-if="item.proof.request.status_code" class="tok-status" :class="`tok-status-${String(item.proof.request.status_code)[0]}`">{{ item.proof.request.status_code }}</span><code v-if="item.proof.request.headers" class="p-research__proof-headers">{{ plainRefs(item.proof.request.headers) }}</code><code v-if="item.proof.request.body" class="p-research__proof-body">{{ plainRefs(item.proof.request.body) }}</code></dd>
                <dt>{{ t('scans.research.proof.expect') }}</dt>
                <dd>
                  <ul class="p-research__checks">
                    <li v-for="(check, index) in item.proof.expect" :key="index"><code>{{ expectSummary(check) }}</code></li>
                  </ul>
                </dd>
                <dt>{{ t('scans.research.proof.control') }}</dt>
                <dd><code class="p-research__proof-line">{{ item.proof.control.method }} {{ plainRefs(item.proof.control.url) }}</code><small v-if="item.proof.control.account">{{ sentAs(item.proof.control) }}</small><span v-if="item.proof.control.status_code" class="tok-status" :class="`tok-status-${String(item.proof.control.status_code)[0]}`">{{ item.proof.control.status_code }}</span><code v-if="item.proof.control.headers" class="p-research__proof-headers">{{ plainRefs(item.proof.control.headers) }}</code><code v-if="item.proof.control.body" class="p-research__proof-body">{{ plainRefs(item.proof.control.body) }}</code></dd>
                <template v-if="item.proof.matrix.length">
                  <dt>{{ t('scans.research.proof.matrix') }}</dt>
                  <dd>
                    <ul class="p-research__matrix">
                      <li v-for="(row, index) in item.proof.matrix" :key="index">
                        <code>{{ row.check }}</code>
                        <span class="p-research__matrix-flow" :class="{ 'is-yes': row.held[0], 'is-no': !row.held[0] }">{{ t('scans.research.proof.matrixFirst') }} {{ row.held[0] ? '✓' : '✗' }}</span>
                        <span class="p-research__matrix-flow" :class="{ 'is-yes': row.held[1], 'is-no': !row.held[1] }">{{ t('scans.research.proof.matrixSecond') }} {{ row.held[1] ? '✓' : '✗' }}</span>
                        <span class="p-research__matrix-flow" :class="{ 'is-yes': row.held[2], 'is-no': !row.held[2] }">{{ t('scans.research.proof.matrixControl') }} {{ row.held[2] ? '✓' : '✗' }}</span>
                        <span v-if="row.held.length > 3" class="p-research__matrix-flow" :class="{ 'is-yes': row.held[3], 'is-no': !row.held[3] }">{{ t('scans.research.proof.matrixAgain') }} {{ row.held[3] ? '✓' : '✗' }}</span>
                      </li>
                    </ul>
                  </dd>
                </template>
                <template v-if="item.proof.caveats.length">
                  <dt>{{ t('scans.research.proof.caveats') }}</dt>
                  <dd>
                    <ul class="p-research__checks">
                      <li v-for="caveat in item.proof.caveats" :key="caveat">{{ caveat }}</li>
                    </ul>
                  </dd>
                </template>
              </dl>
            </div>
          </template>

          <template v-if="stepsOf(data, item.id).length">
            <h4>{{ t('scans.research.steps') }}</h4>
            <ul>
              <li v-for="step in stepsOf(data, item.id)" :key="step.id" :class="`is-${step.kind}`">
                <b>{{ t(`scans.research.step.${step.kind}`) }}</b>
                <p>{{ plainRefs(step.why) }}<code v-if="step.outcome && step.kind !== 'verdict'">{{ step.outcome }}</code></p>
                <template v-if="step.request_url || step.response_excerpt">
                  <div class="p-research__step-bodies">
                    <div class="p-research__step-line">
                      <RouterLink v-if="step.flow_id && step.request_url" :to="{ path: '/proxy', query: { flow: String(step.flow_id) } }" class="p-research__step-request">{{ step.request_method || 'GET' }} {{ step.request_url }}</RouterLink>
                      <code v-else-if="step.request_url" class="p-research__step-request">{{ step.request_method || 'GET' }} {{ step.request_url }}</code>
                      <span v-if="step.response_status" class="tok-status" :class="`tok-status-${String(step.response_status)[0]}`">{{ step.response_status }}</span>
                      <span v-if="step.response_duration_ms !== null" class="p-research__step-duration">{{ (step.response_duration_ms / 1000).toFixed(2) }}s</span>
                    </div>
                    <code v-if="step.request_excerpt" class="p-research__step-body">{{ step.request_excerpt.slice(0, 500) }}</code>
                    <code v-if="step.response_excerpt" class="p-research__step-body">{{ step.response_excerpt.slice(0, 500) }}</code>
                  </div>
                </template>
              </li>
            </ul>
          </template>

          <footer>
            <RouterLink v-if="item.finding_id !== null" :to="{ path: '/targets', query: { finding: String(item.finding_id) } }">{{ t('scans.research.finding') }}</RouterLink>
            <template v-if="live">
              <PButton v-if="item.state === 'open'" size="md" variant="secondary" :disabled="research.busy.value" @click="research.change(item.id, 'next')">{{ t('scans.research.next') }}</PButton>
              <PButton v-if="['open', 'testing', 'needs_input', 'checking'].includes(item.state)" size="md" :disabled="research.busy.value" @click="research.change(item.id, 'drop')">{{ t('scans.research.drop') }}</PButton>
            </template>
          </footer>
        </div>
      </li>
    </ol>
    <p v-else class="p-block__empty">{{ t(live ? 'scans.research.soon' : 'scans.research.none') }}</p>

    <div v-if="said.length || live" class="p-research__talk">
      <p v-for="(message, index) in said" :key="index" :class="{ 'is-relay': message.kind === 'relay' }" class="p-research__said"><small v-if="message.kind === 'relay'">{{ t('scans.research.step.relay') }}</small>{{ message.why }}</p>

      <form v-if="live" @submit.prevent="say">
        <input v-model="text" :aria-label="t('scans.research.say')" :placeholder="t('scans.research.sayHint')" maxlength="3000">
        <PButton variant="primary" size="md" type="submit" :disabled="research.busy.value || !text.trim()">{{ t('scans.research.send') }}</PButton>
      </form>
    </div>
  </section>
</template>

<style scoped>
.p-research {
  display: grid;
  gap: 16px;
}

.p-research > header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px 24px;
  flex-wrap: wrap;
}

.p-research > header small {
  margin-left: auto;
  font-size: 12.5px;
  font-variant-numeric: tabular-nums;
  color: var(--fg-faint);
}

.p-research__now {
  display: flex;
  gap: 12px;
  min-width: 0;
}

.p-research__now > :first-child {
  flex-shrink: 0;
  margin-top: 7px;
}

.p-research__now p {
  margin: 0;
  font-size: 14px;
  line-height: 1.5;
  overflow-wrap: anywhere;
}

.p-research__now strong {
  display: block;
  font-weight: 500;
}

.p-research__now span {
  color: var(--fg-subtle);
}

.p-research ol,
.p-research ul {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-research ol > li {
  padding-left: calc(var(--level) * 22px);
}

.p-research ol > li + li {
  border-top: 1px solid var(--line-soft);
}

.p-research__row {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  min-height: 48px;
  padding: 8px 4px;
  text-align: left;
}

.p-research__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
  border-radius: var(--r-2);
}

.p-research__row > :deep(svg) {
  flex-shrink: 0;
  color: var(--fg-faint);
}

.p-research__statement {
  flex: 1;
  min-width: 0;
  font-size: 14px;
  line-height: 1.45;
  overflow-wrap: anywhere;
}

.p-research__state {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.is-confirmed > .p-research__row .p-research__state,
.is-testing > .p-research__row .p-research__state,
.is-checking > .p-research__row .p-research__state,
.is-needs_input > .p-research__row .p-research__state {
  color: var(--fg);
}

.is-refuted > .p-research__row .p-research__statement,
.is-dropped > .p-research__row .p-research__statement {
  color: var(--fg-subtle);
}

.p-research__more {
  display: grid;
  gap: 16px;
  padding: 4px 4px 22px 28px;
}

.p-research__more dl {
  display: grid;
  grid-template-columns: minmax(120px, 190px) minmax(0, 1fr);
  gap: 10px 20px;
  margin: 0;
  font-size: 13.5px;
  line-height: 1.55;
}

.p-research__more dt,
.p-research__more h4 {
  margin: 0;
  font-size: 12.5px;
  font-weight: 400;
  line-height: 1.7;
  color: var(--fg-faint);
}

.p-research__more dd {
  margin: 0;
  overflow-wrap: anywhere;
  white-space: pre-line;
}

.p-research__cause {
  display: block;
  text-align: left;
  color: var(--accent);
}

.p-research__cause:hover {
  text-decoration: underline;
}

.p-research__refs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.p-research__more ul li {
  display: grid;
  grid-template-columns: minmax(120px, 190px) minmax(0, 1fr);
  gap: 20px;
  padding: 6px 0;
  font-size: 13.5px;
  line-height: 1.55;
}

.p-research__more ul b {
  font-weight: 400;
  color: var(--fg-subtle);
}

.p-research__more ul .is-refused b {
  color: var(--warn);
}

.p-research__more ul p {
  margin: 0;
  overflow-wrap: anywhere;
}

.p-research__more code {
  display: block;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--fg-faint);
}

.p-research__proof {
  display: grid;
  gap: 10px;
  padding: 12px 14px;
  border: 1px solid var(--line-soft);
  border-radius: var(--r-3);
  background: var(--hover);
}

.p-research__proof h4 {
  margin: 0;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-research__proof dl {
  display: grid;
  grid-template-columns: minmax(120px, 190px) minmax(0, 1fr);
  gap: 8px 16px;
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
}

.p-research__proof dt {
  margin: 0;
  font-size: 11.5px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-research__proof dd {
  margin: 0;
  overflow-wrap: anywhere;
}

.p-research__proof-line {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-subtle);
  white-space: pre-wrap;
}

.p-research__proof-body {
  margin-top: 4px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-faint);
  white-space: pre-wrap;
  max-height: 200px;
  overflow: auto;
}

.p-research__extractors {
  margin: 2px 0 0 0;
  padding-left: 16px;
  list-style: none;
  display: grid;
  gap: 2px;
}

.p-research__extractors li {
  font-family: var(--font-mono);
  font-size: 10px;
  color: var(--fg-faint);
}

.p-research__extractors code {
  color: var(--accent);
}

.p-research__matrix {
  margin: 0;
  padding: 0;
  list-style: none;
  display: grid;
  gap: 4px;
}

.p-research__matrix li {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.p-research__matrix code {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-subtle);
}

.p-research__matrix-flow {
  font-family: var(--font-mono);
  font-size: 10px;
  padding: 1px 6px;
  border-radius: var(--r-2);
}

.p-research__matrix-flow.is-yes {
  color: var(--success, #2a7);
  background: var(--success-bg, rgba(34,170,119,0.12));
}

.p-research__matrix-flow.is-no {
  color: var(--danger, #c33);
  background: var(--danger-bg, rgba(204,51,51,0.12));
}

.p-research__checks {
  margin: 0;
  padding: 0;
  list-style: none;
  display: grid;
  gap: 4px;
}

.p-research__checks code {
  display: inline;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-subtle);
}

.p-research__step-bodies {
  display: grid;
  gap: 4px;
  margin-top: 4px;
  padding-left: 0;
}

.p-research__step-line {
  display: flex;
  align-items: baseline;
  gap: 8px;
}

.p-research__step-request {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--accent);
  white-space: pre-wrap;
}

a.p-research__step-request:hover {
  text-decoration: underline;
}

.p-research__step-duration {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
  font-variant-numeric: tabular-nums;
}

.p-research__step-body {
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
  white-space: pre-wrap;
  max-height: 120px;
  overflow: auto;
  padding: 4px 6px;
  border-radius: var(--r-2);
  background: var(--hover);
}

.p-research__more footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 13.5px;
}

.p-research__more footer:empty {
  display: none;
}

.p-research__more footer a {
  color: var(--accent);
}

.p-research__talk {
  display: grid;
  gap: 8px;
}

.p-research__said {
  justify-self: end;
  max-width: 85%;
  margin: 0;
  padding: 8px 13px;
  border-radius: var(--r-3) var(--r-3) var(--r-1) var(--r-3);
  background: var(--accent-soft);
  font-size: 13.5px;
  line-height: 1.5;
  color: var(--fg);
  overflow-wrap: anywhere;
  white-space: pre-line;
}

.p-research__said.is-relay {
  background: var(--hover);
}

.p-research__said small {
  display: block;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-research__talk form {
  display: flex;
  gap: 8px;
}

.p-research__talk input {
  flex: 1;
  min-width: 0;
  height: 40px;
  padding: 0 14px;
  border: 0;
  border-radius: var(--r-3);
  background: var(--hover);
  font-size: 13.5px;
  color: var(--fg);
  outline: none;
}

.p-research__talk input:focus {
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

@container (max-width: 560px) {
  .p-research__more {
    padding-left: 4px;
  }

  .p-research__more dl,
  .p-research__more ul li {
    grid-template-columns: minmax(0, 1fr);
    gap: 2px;
  }

  .p-research__more dd {
    margin-bottom: 8px;
  }
}
</style>
