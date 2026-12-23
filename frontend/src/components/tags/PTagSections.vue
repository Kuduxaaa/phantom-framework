<script setup lang="ts">
/**
 * The objects that carry a tag, by kind: captured requests (open in
 * History with the request selected), targets (open the target page)
 * and findings (open the finding inspector). Each row has a right-click
 * menu (`PTagObjectRow`).
 */

import { useRouter } from 'vue-router'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PMethodChip from '@/components/molecules/PMethodChip.vue'
import PTargetTypeGlyph from '@/components/molecules/PTargetTypeGlyph.vue'
import PTagObjectRow from './PTagObjectRow.vue'
import PTagSection from './PTagSection.vue'
import type { TagPageState } from '@/composables/useTagPage'
import { useFindingsStore } from '@/stores/findings'
import { useTargetsStore } from '@/stores/targets'
import { historyLink } from '@/utils/tagPage'

interface Props {
  tagId: number
  state: TagPageState
}

const props = defineProps<Props>()

const router = useRouter()
const targets = useTargetsStore()
const findings = useFindingsStore()

function openFlow(id: number): void {
  void router.push(historyLink(props.tagId, id))
}

function openTarget(id: number): void {
  targets.setActive(id)
  void router.push('/targets')
}

function openFinding(id: number): void {
  findings.inspect(id)
  void router.push('/findings')
}
</script>

<template>
  <div class="p-tag-sections">
    <PTagSection title="Requests" :count="state.flowRows.value.length" empty="No captured request carries this tag.">
      <template #action>
        <button v-if="state.flowRows.value.length" type="button" class="p-tag-sections__link" @click="router.push(historyLink(tagId))">Show in History</button>
      </template>

      <PTagObjectRow
        v-for="row in state.flowRows.value"
        kind="flow"
        :object-id="row.annotation.object_id"
        :key="`flow-${row.annotation.object_id}`"
        :title="row.object ? `${row.object.host}${row.object.path}` : ''"
        :detail="row.object ? `${row.object.error ? 'Failed' : row.object.status || '—'} · #${row.object.id}` : ''"
        :bookmarked="row.annotation.bookmarked"
        :note="row.annotation.note"
        :available="Boolean(row.object)"
        @open="openFlow(row.annotation.object_id)"
      >
        <template #lead><PMethodChip v-if="row.object" :method="row.object.method" /></template>
      </PTagObjectRow>
    </PTagSection>

    <div class="p-tag-sections__pair">
      <PTagSection title="Targets" :count="state.targetRows.value.length" empty="No target carries this tag.">
        <PTagObjectRow
          v-for="row in state.targetRows.value"
          kind="target"
          :object-id="row.annotation.object_id"
          :key="`target-${row.annotation.object_id}`"
          :title="row.object?.identifier ?? ''"
          :detail="row.object ? `${row.object.status.toLowerCase()} · ${row.object.findings_count} ${row.object.findings_count === 1 ? 'finding' : 'findings'}` : ''"
          :bookmarked="row.annotation.bookmarked"
          :note="row.annotation.note"
          :available="Boolean(row.object)"
          @open="openTarget(row.annotation.object_id)"
        >
          <template #lead><PTargetTypeGlyph v-if="row.object" :type="row.object.target_type" /></template>
        </PTagObjectRow>
      </PTagSection>

      <PTagSection title="Findings" :count="state.findingRows.value.length" empty="No finding carries this tag.">
        <PTagObjectRow
          v-for="row in state.findingRows.value"
          kind="finding"
          :object-id="row.annotation.object_id"
          :key="`finding-${row.annotation.object_id}`"
          :title="row.object?.title ?? ''"
          :detail="row.object ? `${row.object.status.toLowerCase()} · ${row.object.target_identifier ?? ''}` : ''"
          :bookmarked="row.annotation.bookmarked"
          :note="row.annotation.note"
          :available="Boolean(row.object)"
          @open="openFinding(row.annotation.object_id)"
        >
          <template #lead><PSeverityBadge v-if="row.object" :level="row.object.severity" /></template>
        </PTagObjectRow>
      </PTagSection>
    </div>
  </div>
</template>

<style scoped>
.p-tag-sections {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.p-tag-sections__pair {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
  align-items: start;
}

.p-tag-sections__link {
  font-size: 12px;
  font-weight: 500;
  color: var(--fg-subtle);
  transition: color var(--dur-fast) var(--ease);
}

.p-tag-sections__link:hover {
  color: var(--fg);
}

@media (max-width: 1000px) {
  .p-tag-sections__pair {
    grid-template-columns: minmax(0, 1fr);
  }
}

@media (max-width: 639.98px) {
  .p-tag-sections__pair {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
