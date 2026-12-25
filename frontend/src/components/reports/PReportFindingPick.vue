<script setup lang="ts">
/**
 * The findings a new report includes, chosen explicitly: a search, one
 * chip per severity that selects (or clears) all of it, "Select shown",
 * and the list most severe first with severity, status and target.
 * False positives and duplicates are flagged, since a report including
 * them cannot be exported or finalised without forcing. Two chosen
 * findings that look like one bug say so. **Evidence** on
 * a chosen finding picks which of its linked requests the report shows.
 */

import { computed } from 'vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PStatusPill from '@/components/atoms/PStatusPill.vue'
import PReportEvidencePick from './PReportEvidencePick.vue'
import type { NewReportForm } from '@/composables/useNewReportForm'
import { useFindingsStore } from '@/stores/findings'
import { findingReview } from '@/utils/reports/finding'

interface Props {
  form: NewReportForm
}

const props = defineProps<Props>()

const findings = useFindingsStore()

const allShown = computed<boolean>(() => props.form.visible.value.length > 0 && props.form.visible.value.every((finding) => props.form.selected.value.has(finding.id)))
</script>

<template>
  <section class="p-finding-pick" aria-labelledby="p-finding-pick-title">
    <header class="p-finding-pick__head">
      <h3 id="p-finding-pick-title">Findings</h3>
      <span class="p-finding-pick__count">{{ form.selected.value.size }} of {{ form.ordered.value.length }} chosen</span>
    </header>

    <p v-if="findings.loading && !findings.items.length" class="p-finding-pick__empty">Loading findings…</p>

    <p v-else-if="!findings.items.length" class="p-finding-pick__empty">
      There are no findings yet. The report starts without finding sections; add them later from the outline.
    </p>

    <template v-else>
      <PSearchInput v-model="form.search.value" placeholder="Search title, target, URL or CWE" />

      <div class="p-finding-pick__chips" role="group" aria-label="Select by severity">
        <button
          v-for="entry in form.counts.value"
          :key="entry.severity"
          type="button"
          class="p-finding-pick__chip"
          :class="{ 'is-on': entry.chosen === entry.total, 'is-some': entry.chosen > 0 && entry.chosen < entry.total }"
          :aria-pressed="entry.chosen === entry.total"
          :title="`Select every ${entry.severity.toLowerCase()} finding`"
          @click="form.toggleSeverity(entry.severity)"
        >
          <PSeverityBadge :level="entry.severity" variant="dot" />
          <span>{{ entry.chosen }}/{{ entry.total }}</span>
        </button>

        <button type="button" class="p-finding-pick__all" :disabled="!form.visible.value.length" @click="form.toggleVisible()">
          {{ allShown ? 'Clear shown' : 'Select shown' }}
        </button>
      </div>

      <ul class="p-finding-pick__list" aria-label="Findings to include">
        <li v-for="finding in form.visible.value" :key="finding.id">
          <label class="p-finding-pick__row" :class="{ 'is-on': form.selected.value.has(finding.id), 'is-flagged': findingReview(finding.status) === 'rejected' }">
            <input type="checkbox" :checked="form.selected.value.has(finding.id)" @change="form.toggle(form.selected, finding.id)" />

            <span class="p-finding-pick__main">
              <span class="p-finding-pick__title">{{ finding.title }}</span>
              <span class="p-finding-pick__sub">
                <PSeverityBadge :level="finding.severity" variant="dot" />
                <span v-if="finding.target_identifier">{{ finding.target_identifier }}</span>
                <span v-if="finding.cvss_score">CVSS {{ finding.cvss_score }}</span>
              </span>
              <span v-if="findingReview(finding.status) === 'rejected'" class="p-finding-pick__flag">
                Marked {{ finding.status.toLowerCase().replace('_', ' ') }}: blocks export and finalising
              </span>
              <span v-if="form.repeats(finding.id).length" class="p-finding-pick__flag">
                Looks the same as {{ form.repeats(finding.id).map((title) => `“${title}”`).join(', ') }}, also chosen
              </span>
            </span>

            <PStatusPill :status="finding.status" />
            <button
              v-if="form.selected.value.has(finding.id)"
              type="button"
              class="p-finding-pick__evidence"
              :aria-expanded="form.opened.value.has(finding.id)"
              @click.prevent="form.toggle(form.opened, finding.id)"
            >Evidence{{ form.evidence.value.get(finding.id) ? ` (${form.evidence.value.get(finding.id)!.size})` : '' }}</button>
          </label>
          <PReportEvidencePick
            v-if="form.selected.value.has(finding.id) && form.opened.value.has(finding.id)"
            :finding-id="finding.id"
            :picked="form.evidence.value.get(finding.id)"
            @change="(flows) => form.setEvidence(finding.id, flows)"
          />
        </li>

        <li v-if="!form.visible.value.length" class="p-finding-pick__empty">
          No finding matches “{{ form.search.value }}”.
        </li>
      </ul>
    </template>
  </section>
</template>

<style scoped src="./finding-pick.css"></style>
