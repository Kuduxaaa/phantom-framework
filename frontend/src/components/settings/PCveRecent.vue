<script setup lang="ts">
/**
 * New CVEs in the library: how many were published in the last 7 and 30
 * days, how many of them name a technology of the inventory, and the
 * latest ones, those first. A match is by product name, not version, so
 * the page says a CVE names a technology, never that it applies.
 */

import { computed } from 'vue'
import PSeverityMark from '@/components/atoms/PSeverityMark.vue'
import PFactStrip, { type Fact } from '@/components/molecules/PFactStrip.vue'
import type { RecentCve, RecentCves } from '@/api/cveTypes'
import { t, tn } from '@/i18n'
import type { Severity } from '@/types'
import { fmtRel } from '@/utils/time'

interface Props {
  recent: RecentCves
  failed: boolean
}

const props = defineProps<Props>()

const facts = computed<Fact[]>(() => [
  { label: t('settings.cves.recent.week'), value: props.recent.last_7_days.toLocaleString() },
  { label: t('settings.cves.recent.month'), value: props.recent.last_30_days.toLocaleString() },
  {
    label: t('settings.cves.recent.matching'),
    value: props.recent.matching.toLocaleString(),
    hint:  props.recent.without_product ? tn('settings.cves.recent.unnamed', props.recent.without_product) : undefined,
  },
])

/**
 * The CVSS score of a CVE with its version, or that nobody rated it yet.
 */
function rating(entry: RecentCve): string {
  return entry.score == null ? t('settings.cves.recent.unrated') : `${entry.score.toFixed(1)}${entry.cvss_version ? ` · CVSS ${entry.cvss_version}` : ''}`
}
</script>

<template>
  <section class="p-cve-recent">
    <header>
      <h2>{{ t('settings.cves.recent.title') }}</h2>
      <p v-if="recent.as_of" :class="{ 'is-warn': failed }">
        {{ failed ? t('settings.cves.recent.failed', { when: fmtRel(new Date(recent.as_of)) }) : t('settings.cves.recent.asOf', { when: fmtRel(new Date(recent.as_of)) }) }}
      </p>
      <p v-else :class="{ 'is-warn': failed }">{{ failed ? t('settings.cves.recent.neverFailed') : t('settings.cves.recent.never') }}</p>
    </header>

    <template v-if="recent.as_of">
      <PFactStrip :facts="facts" />

      <ul v-if="recent.items.length" class="p-cve-recent__list">
        <li v-for="entry in recent.items" :key="entry.cve_id">
          <code>{{ entry.cve_id }}</code>
          <span>
            {{ entry.summary }}
            <small>
              <template v-if="entry.technologies.length">{{ t('settings.cves.recent.names', { list: entry.technologies.join(', ') }) }} · </template>
              <template v-if="entry.exploited">{{ t('settings.cves.recent.exploited') }} · </template>
              {{ fmtRel(new Date(entry.published)) }}
            </small>
          </span>
          <b>
            <PSeverityMark v-if="entry.severity" :level="entry.severity as Lowercase<Severity>" />
            {{ rating(entry) }}
          </b>
        </li>
      </ul>
      <p v-else>{{ t('settings.cves.recent.none') }}</p>
    </template>
  </section>
</template>

<style scoped>
.p-cve-recent {
  display: grid;
  gap: 12px;
  margin-top: 10px;
}

.p-cve-recent h2 {
  margin: 0;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-cve-recent p {
  margin: 0;
  font-size: 12px;
  line-height: 1.5;
  color: var(--fg-faint);
}

.p-cve-recent header p {
  margin-top: 2px;
}

.p-cve-recent p.is-warn {
  color: var(--warn);
}

.p-cve-recent__list {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-cve-recent__list li {
  display: grid;
  grid-template-columns: 130px minmax(0, 1fr) auto;
  gap: 14px;
  align-items: baseline;
  padding: 10px 0;
  border-bottom: 1px solid var(--line-soft);
  font-size: 13px;
  line-height: 1.5;
}

.p-cve-recent__list code {
  font-family: var(--font-mono);
  font-size: 12px;
}

.p-cve-recent__list small {
  display: block;
  margin-top: 2px;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-cve-recent__list b {
  display: inline-flex;
  align-items: baseline;
  gap: 8px;
  font-weight: 500;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

@media (max-width: 639.98px) {
  .p-cve-recent__list li {
    grid-template-columns: minmax(0, 1fr) auto;
  }

  .p-cve-recent__list span {
    grid-column: 1 / -1;
    grid-row: 2;
  }
}
</style>
