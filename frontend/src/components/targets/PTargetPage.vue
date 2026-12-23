<script setup lang="ts">
/**
 * One target on one page: its name and actions, a description, the
 * numbers that sum it up, its findings, scans and notes (or how to start
 * while there is nothing), and beside them its properties (status,
 * type, what scans detected) with the bookmark, tags and quick note.
 */

import { computed, ref, toRef, watch } from 'vue'
import { useRouter } from 'vue-router'
import PObjectAnnotations from '@/components/annotations/PObjectAnnotations.vue'
import PFindingLines from '@/components/findings/PFindingLines.vue'
import PButton from '@/components/atoms/PButton.vue'
import PFactStrip, { type Fact } from '@/components/molecules/PFactStrip.vue'
import PObjectNotes from '@/components/notes/PObjectNotes.vue'
import PScanLines from '@/components/scans/PScanLines.vue'
import PTargetActions from './PTargetActions.vue'
import PTargetDescription from './PTargetDescription.vue'
import PTargetProperties from './PTargetProperties.vue'
import { useTargetDetail } from '@/composables/useTargetDetail'
import type { Target } from '@/types'
import { isOpenFinding } from '@/utils/findingView'
import { fmtRel } from '@/utils/time'

interface Props {
  target: Target
}

const props = defineProps<Props>()

const LIMIT = 8

const detail = useTargetDetail(toRef(props, 'target'))

const router = useRouter()

const open = computed(() => detail.targetFindings.value.filter(isOpenFinding).length)

const worst = computed<string>(() => detail.mix.value.slice(0, 2).map((part) => `${part.count} ${part.sev}`).join(', '))

const facts = computed<Fact[]>(() => [
  { label: 'Open findings', value: String(open.value), hint: worst.value || undefined },
  { label: 'Scans',         value: String(detail.targetScans.value.length) },
  { label: 'Last scanned',  value: props.target.last_scanned_at ? fmtRel(props.target.last_scanned_at) : 'Never' },
  ...(props.target.risk_score ? [{ label: 'Risk', value: String(props.target.risk_score), hint: 'of 100' }] : []),
])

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

      <PTargetDescription class="p-target__about" :target="target" />
      <PFactStrip class="p-target__facts" :facts="facts" />

      <div class="p-target__main">
        <section v-if="!detail.targetScans.value.length && !detail.targetFindings.value.length" class="p-target__start">
          <h2>Nothing is known about it yet</h2>
          <p>A scan crawls it and runs your signatures. Or browse it through the proxy, and what you capture is kept with it.</p>
          <div>
            <PButton variant="secondary" @click="detail.runScan">Run the first scan</PButton>
            <PButton variant="ghost" @click="router.push('/proxy')">Open Proxy</PButton>
          </div>
        </section>

        <template v-else>
          <section class="p-block">
            <header class="p-block__head">
              <h2>Findings</h2>
              <span v-if="detail.mix.value.length" class="p-target__mix" aria-hidden="true">
                <i v-for="part in detail.mix.value" :key="part.sev" :style="{ flexGrow: part.count, background: `var(--sev-${part.sev})` }" :title="`${part.count} ${part.sev}`" />
              </span>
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
        </template>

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
  grid-template-columns: minmax(0, 1fr) 264px;
  gap: 24px 56px;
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

.p-target__about {
  grid-column: 1 / -1;
  max-width: 720px;
  margin-top: -14px;
}

.p-target__facts {
  grid-column: 1 / -1;
}

.p-target__mix {
  display: flex;
  gap: 2px;
  width: 96px;
  height: 5px;
}

.p-target__mix i {
  flex-basis: 0;
  border-radius: 3px;
}

.p-target__start h2 {
  margin: 0;
  font-size: 15px;
  font-weight: 500;
}

.p-target__start p {
  max-width: 480px;
  margin: 6px 0 16px;
  font-size: 14px;
  line-height: 1.6;
  color: var(--fg-subtle);
}

.p-target__start div {
  display: flex;
  gap: 8px;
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

@container (max-width: 820px) {
  .p-target__inner {
    grid-template-columns: minmax(0, 1fr);
    padding: 28px 24px 48px;
  }
}

@container (max-width: 480px) {
  .p-target__inner {
    gap: 22px;
    padding: 20px 16px 40px;
  }

  .p-target__head {
    flex-direction: column;
    align-items: stretch;
    gap: 14px;
  }

  .p-target__head h1 {
    font-size: 21px;
    white-space: normal;
    overflow-wrap: anywhere;
  }

  .p-target__about {
    margin-top: 0;
  }

  .p-target__main {
    gap: 28px;
  }
}
</style>
