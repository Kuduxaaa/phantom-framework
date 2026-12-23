<script setup lang="ts">
/**
 * One target on one page: its name and actions, a description, its
 * findings, scans and notes, and beside them its properties (status,
 * type, what scans detected) with the bookmark, tags and quick note.
 */

import { computed, ref, toRef, watch } from 'vue'
import PObjectAnnotations from '@/components/annotations/PObjectAnnotations.vue'
import PFindingLines from '@/components/findings/PFindingLines.vue'
import PObjectNotes from '@/components/notes/PObjectNotes.vue'
import PScanLines from '@/components/scans/PScanLines.vue'
import PTargetActions from './PTargetActions.vue'
import PTargetDescription from './PTargetDescription.vue'
import PTargetProperties from './PTargetProperties.vue'
import { useTargetDetail } from '@/composables/useTargetDetail'
import type { Target } from '@/types'

interface Props {
  target: Target
}

const props = defineProps<Props>()

const LIMIT = 8

const detail = useTargetDetail(toRef(props, 'target'))

const all = ref<boolean>(false)

watch(() => props.target.id, () => {
  all.value = false
})

const findings = computed(() => (all.value ? detail.targetFindings.value : detail.targetFindings.value.slice(0, LIMIT)))
</script>

<template>
  <div class="p-target">
    <div class="p-target__inner">
      <header class="p-target__head">
        <h1 :title="target.identifier">{{ target.identifier }}</h1>
        <PTargetActions
          :target="target"
          :can-open="Boolean(detail.openUrl.value)"
          :scanned="detail.targetScans.value.length > 0"
          @open="detail.openInBrowser"
          @rescan="detail.rescan"
          @scan="detail.runScan"
        />
      </header>

      <div class="p-target__main">
        <PTargetDescription :target="target" />

        <section class="p-block">
          <header class="p-block__head">
            <h2>Findings <span v-if="detail.targetFindings.value.length">{{ detail.targetFindings.value.length }}</span></h2>
          </header>
          <p v-if="!findings.length" class="p-block__empty">Nothing found here yet.</p>
          <template v-else>
            <PFindingLines :findings="findings" @open="detail.inspectFinding" />
            <button v-if="findings.length < detail.targetFindings.value.length" type="button" class="p-block__more" @click="all = true">Show all {{ detail.targetFindings.value.length }}</button>
          </template>
        </section>

        <section class="p-block">
          <header class="p-block__head"><h2>Scans</h2></header>
          <p v-if="!detail.targetScans.value.length" class="p-block__empty">Not scanned yet.</p>
          <PScanLines v-else :scans="detail.targetScans.value" in-target @open="detail.openScan" />
        </section>

        <PObjectNotes class="p-target__notes" kind="target" :id="target.id" :label="target.identifier" />
      </div>

      <aside class="p-target__side" aria-label="Properties">
        <PTargetProperties :target="target" />
        <PObjectAnnotations kind="target" :object-id="target.id" />
      </aside>
    </div>
  </div>
</template>

<style scoped>
.p-target {
  flex: 1;
  min-height: 0;
  overflow: auto;
  container-type: inline-size;
}

.p-target__inner {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 248px;
  gap: 28px 56px;
  max-width: 1080px;
  margin: 0 auto;
  padding: 40px 48px 64px;
}

.p-target__head {
  grid-column: 1 / -1;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 24px;
}

.p-target__head h1 {
  min-width: 0;
  margin: 0;
  overflow: hidden;
  font-size: 24px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.25;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-target__main {
  display: flex;
  flex-direction: column;
  gap: 36px;
  min-width: 0;
}

.p-target__side {
  display: flex;
  flex-direction: column;
  gap: 24px;
  min-width: 0;
}

@container (max-width: 859.98px) {
  .p-target__inner {
    grid-template-columns: minmax(0, 1fr);
    padding: 28px 24px 48px;
  }

  .p-target__side {
    grid-row: 2;
  }
}

@media (max-width: 639.98px) {
  .p-target__inner {
    padding: 18px 16px 40px;
  }

  .p-target__head {
    flex-wrap: wrap;
    gap: 14px;
  }

  .p-target__main {
    gap: 28px;
  }
}
</style>
