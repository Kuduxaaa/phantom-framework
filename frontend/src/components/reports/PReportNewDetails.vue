<script setup lang="ts">
/**
 * Step two of a new report, below the findings: the title (the
 * template's when left empty), the details with the template's required
 * ones first and marked, notes to embed as sections, and automatic
 * evidence (requests the findings and the notes about them reference).
 */

import { computed } from 'vue'
import PToggle from '@/components/atoms/PToggle.vue'
import type { NewReportForm } from '@/composables/useNewReportForm'
import { META_FIELDS } from '@/utils/reports/details'

interface Props {
  form: NewReportForm
}

const props = defineProps<Props>()

const required = computed<Set<string>>(() => new Set(props.form.template.value?.required_meta ?? []))
const fields = computed(() => [...META_FIELDS].sort((a, b) => Number(required.value.has(b.key)) - Number(required.value.has(a.key))))
</script>

<template>
  <section class="p-new-details" aria-labelledby="p-new-details-title">
    <h3 id="p-new-details-title">Details</h3>

    <label class="p-new-details__field is-wide">
      <span>Title</span>
      <input v-model="form.title.value" type="text" maxlength="200" :placeholder="form.template.value?.title ?? 'Report title'" />
    </label>

    <div class="p-new-details__grid">
      <label v-for="field in fields" :key="field.key" class="p-new-details__field" :class="{ 'has-problem': form.problems.value[field.key] }">
        <span>
          {{ field.label }}
          <em v-if="required.has(field.key) && !String(form.meta[field.key] ?? '').trim()" class="p-new-details__req">needed to export</em>
        </span>
        <input v-model="form.meta[field.key]" :type="field.type" :placeholder="field.placeholder" :aria-invalid="Boolean(form.problems.value[field.key])" />
        <small v-if="form.problems.value[field.key]" role="alert">{{ form.problems.value[field.key] }}</small>
      </label>
    </div>

    <p v-if="form.missing.value.length" class="p-new-details__hint">
      You can create the draft without these and fill them in before you export.
    </p>

    <label class="p-new-details__switch">
      <span>
        <strong>Add evidence automatically</strong>
        <small>Requests that each finding, or notes referencing it, point to.</small>
      </span>
      <PToggle v-model="form.autoEvidence.value" />
    </label>

    <details v-if="form.notes.value.length" class="p-new-details__notes">
      <summary>Embed notes <span>{{ form.noteIds.value.size ? `${form.noteIds.value.size} chosen` : 'optional' }}</span></summary>

      <ul>
        <li v-for="note in form.notes.value" :key="note.id">
          <label>
            <input type="checkbox" :checked="form.noteIds.value.has(note.id)" @change="form.toggle(form.noteIds, note.id)" />
            <span>{{ note.title }}</span>
          </label>
        </li>
      </ul>
    </details>
  </section>
</template>

<style scoped src="./new-details.css"></style>
