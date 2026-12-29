<script setup lang="ts">
/**
 * The host on one page: what is worth attention, the host in facts, and
 * the records behind them for whoever wants to check.
 */

import { computed } from 'vue'
import PDisclosure from '@/components/atoms/PDisclosure.vue'
import PReconIssues from './PReconIssues.vue'
import type { ReconRun } from '@/api/reconTypes'
import { reconFacts, reconIssues, reconTechnologies } from '@/utils/recon'

interface Props {
  run: ReconRun
}

const props = defineProps<Props>()

const issues = computed(() => reconIssues(props.run.checks))
const facts = computed(() => reconFacts(props.run))
const technologies = computed(() => reconTechnologies(props.run))
const other = computed(() => props.run.checks.filter((check) => !['warn', 'bad'].includes(check.state)))
const records = computed(() => Object.entries(props.run.result.dns?.records ?? {}).flatMap(([kind, values]) => values.map((value) => ({ kind, value }))))
const services = computed(() => props.run.result.tls?.services ?? [])
const open = computed(() => props.run.result.ports?.open ?? [])

const SAID = { ok: 'Good', info: 'Note', unknown: 'Not known', warn: '', bad: '' }

function versions(accepted: Record<string, boolean | null>): string {
  return Object.entries(accepted).map(([name, state]) => `${name} ${state === null ? 'not tried' : state ? 'accepted' : 'refused'}`).join(', ')
}
</script>

<template>
  <div class="p-rover">
    <div class="p-rover__main" :class="{ 'is-alone': !facts.length && !technologies.length }">
      <section>
        <h2>Worth attention</h2>
        <PReconIssues v-if="issues.length" :issues="issues" :running="run.status === 'running'" />
        <p v-else class="p-block__empty">{{ run.status === 'running' ? 'Nothing so far.' : 'Nothing to gossip about. Rare, but it happens.' }}</p>
      </section>

      <aside v-if="facts.length || technologies.length">
        <h2>The host</h2>
        <ul v-if="technologies.length" class="p-rover__tech" aria-label="Technologies">
          <li v-for="item in technologies" :key="item.name">{{ item.name }}<span v-if="item.version">{{ item.version }}</span></li>
        </ul>
        <dl class="p-rover__facts">
          <div v-for="fact in facts" :key="fact.label">
            <dt>{{ fact.label }}</dt>
            <dd>{{ fact.value }}<small v-if="fact.hint">{{ fact.hint }}</small></dd>
          </div>
        </dl>
      </aside>
    </div>

    <section class="p-rover__more">
      <PDisclosure v-if="other.length" title="Other checks" :count="other.length">
        <dl class="p-rover__rows">
          <div v-for="check in other" :key="check.id"><dt>{{ SAID[check.state] }}</dt><dd>{{ check.title }}<small v-if="check.text">{{ check.text }}</small></dd></div>
        </dl>
      </PDisclosure>

      <PDisclosure v-if="open.length" title="Open ports" :count="open.length">
        <dl class="p-rover__rows">
          <div v-for="item in open" :key="item.port"><dt>{{ item.port }}</dt><dd>{{ item.service === 'unknown' ? 'Not recognised' : item.service }}<small v-if="item.product">{{ item.product }}</small></dd></div>
        </dl>
      </PDisclosure>

      <PDisclosure v-if="services.length" title="TLS" :count="services.length">
        <dl v-for="item in services" :key="item.port" class="p-rover__rows">
          <div><dt>Port</dt><dd>{{ item.port }}</dd></div>
          <div><dt>Issued by</dt><dd>{{ item.self_signed ? 'Itself (self-signed)' : item.issuer }}<small v-if="item.why">{{ item.why }}</small></dd></div>
          <div><dt>Valid</dt><dd>{{ item.not_before.slice(0, 10) }} to {{ item.not_after.slice(0, 10) }}</dd></div>
          <div><dt>Names</dt><dd>{{ item.names.join(', ') || item.subject }}</dd></div>
          <div><dt>Key</dt><dd>{{ item.key }}</dd></div>
          <div><dt>Versions</dt><dd>{{ versions(item.versions) }}</dd></div>
          <div v-if="item.forward_secrecy !== null"><dt>Forward secrecy</dt><dd>{{ item.forward_secrecy ? 'Always' : 'Not always' }}</dd></div>
        </dl>
      </PDisclosure>

      <PDisclosure v-if="records.length" title="DNS records" :count="records.length">
        <dl class="p-rover__rows">
          <div v-for="(item, index) in records" :key="index"><dt>{{ item.kind }}</dt><dd class="is-code">{{ item.value }}</dd></div>
        </dl>
      </PDisclosure>
    </section>
  </div>
</template>

<style scoped>
.p-rover {
  display: grid;
  gap: 32px;
}

.p-rover h2 {
  margin: 0 0 6px;
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-rover__main {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 320px;
  gap: 48px;
  align-items: start;
}

.p-rover__main.is-alone {
  grid-template-columns: minmax(0, 1fr);
}

.p-rover aside {
  padding: 20px 24px;
  border: 1px solid var(--line);
  border-radius: var(--r-4);
}

.p-rover__tech {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 12px 0 0;
  padding: 0;
  list-style: none;
}

.p-rover__tech li {
  padding: 3px 9px;
  border-radius: var(--r-2);
  background: var(--active);
  font-size: var(--t-base);
}

.p-rover__tech span {
  margin-left: 5px;
  color: var(--fg-faint);
}

.p-rover__facts {
  display: grid;
  gap: 14px;
  margin: 14px 0 0;
}

.p-rover dt {
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rover dd {
  margin: 4px 0 0;
  overflow-wrap: anywhere;
  font-size: var(--t-md);
  font-variant-numeric: tabular-nums;
}

.p-rover small {
  display: block;
  margin-top: 2px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-rover__more {
  display: grid;
  gap: 8px;
}

.p-rover__rows {
  margin: 0 0 12px 20px;
}

.p-rover__rows div {
  display: grid;
  grid-template-columns: 120px minmax(0, 1fr);
  gap: 16px;
  padding: 8px 0;
  border-top: 1px solid var(--line-soft);
}

.p-rover__rows dd {
  margin: 0;
  font-size: var(--t-base);
}

.p-rover__rows .is-code {
  font-family: var(--font-mono);
  font-size: var(--t-base);
}

@container (max-width: 860px) {
  .p-rover__main {
    grid-template-columns: minmax(0, 1fr);
    gap: 28px;
  }
}

@container (max-width: 480px) {
  .p-rover__rows {
    margin-left: 0;
  }

  .p-rover__rows div {
    grid-template-columns: 84px minmax(0, 1fr);
  }
}
</style>
