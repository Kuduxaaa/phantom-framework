<script setup lang="ts">
/**
 * One target on one page: its name and actions, a description, the
 * numbers that sum it up, its attack surface, its findings by weakness,
 * its latest scans and notes (or how to start
 * while there is nothing), and beside them its properties (status,
 * type, what scans detected) with the bookmark, tags and quick note.
 */

import { computed, ref, toRef, watch } from 'vue'
import { useRouter } from 'vue-router'
import PObjectAnnotations from '@/components/annotations/PObjectAnnotations.vue'
import PFindingGroups from '@/components/findings/PFindingGroups.vue'
import PBackLink from '@/components/atoms/PBackLink.vue'
import PButton from '@/components/atoms/PButton.vue'
import PSeverityBar from '@/components/molecules/PSeverityBar.vue'
import PFactStrip, { type Fact } from '@/components/molecules/PFactStrip.vue'
import PObjectNotes from '@/components/notes/PObjectNotes.vue'
import PScanLines from '@/components/scans/PScanLines.vue'
import PTargetActions from './PTargetActions.vue'
import PTargetDescription from './PTargetDescription.vue'
import PTargetProperties from './PTargetProperties.vue'
import PTargetSurface from './PTargetSurface.vue'
import { useTargetDetail } from '@/composables/useTargetDetail'
import { useTargetSurface } from '@/composables/useTargetSurface'
import { useTargetPort } from '@/composables/useTargetPort'
import type { Target } from '@/types'
import { isOpenFinding } from '@/utils/findingView'
import { fmtRel } from '@/utils/time'

interface Props {
  target: Target
}

const props = defineProps<Props>()

const LIMIT = 5

const detail = useTargetDetail(toRef(props, 'target'))
const { origins, total, state, cut, load } = useTargetSurface(toRef(props, 'target'))

const router = useRouter()
const port = useTargetPort(toRef(props, 'target'))

const open = computed(() => detail.targetFindings.value.filter(isOpenFinding))

const worst = computed<string>(() => detail.mix.value.slice(0, 2).map((part) => `${part.count} ${part.sev}`).join(', '))

const facts = computed<Fact[]>(() => [
  { label: 'Endpoints',     value: state.value === 'ready' ? `${total.value}${cut.value ? '+' : ''}` : '—', hint: origins.value.length > 1 ? `on ${origins.value.length} origins` : undefined },
  { label: 'Open findings', value: String(open.value.length), hint: worst.value || undefined },
  { label: 'Scans',         value: String(detail.targetScans.value.length) },
  { label: 'Last scanned',  value: props.target.last_scanned_at ? fmtRel(props.target.last_scanned_at) : 'Never' },
])

const all = ref<boolean>(false)

watch(() => props.target.id, () => {
  all.value = false
})

const scans = computed(() => (all.value ? detail.targetScans.value : detail.targetScans.value.slice(0, LIMIT)))
</script>

<template>
  <div class="p-target">
    <div class="p-target__inner">
      <PBackLink class="p-target__back" to="/targets" label="Targets" />
      <header class="p-target__head">
        <h1 :title="target.identifier">{{ target.identifier }}<template v-if="port.only.value">:{{ port.only.value }}</template><span v-else-if="port.every.value" class="p-any-port">any port</span></h1>
        <PTargetActions
          :target="target"
          :can-open="Boolean(detail.openUrl.value)"
          :scanned="detail.targetScans.value.length > 0"
          @open="detail.openInBrowser"
          @rescan="detail.rescan"
          @scan="detail.runScan"
          @check-source="detail.checkSource"
        />
      </header>

      <PTargetDescription class="p-target__about" :target="target" />
      <PFactStrip class="p-target__facts" :facts="facts" />

      <div class="p-target__main">
        <section v-if="state === 'ready' && !total && !detail.targetScans.value.length && !detail.targetFindings.value.length" class="p-target__start">
          <h2>Nothing is known about it yet</h2>
          <p>A scan crawls it and runs your signatures. Or browse it through the proxy, and what you capture is kept with it.</p>
          <div>
            <PButton variant="secondary" @click="detail.runScan">Run the first scan</PButton>
            <PButton variant="ghost" @click="router.push('/proxy')">Open Proxy</PButton>
          </div>
        </section>

        <template v-else>
          <PTargetSurface :origins="origins" :total="total" :state="state" :cut="cut" @retry="load" />

          <section class="p-block">
            <header class="p-block__head"><h2>Findings <span v-if="detail.targetFindings.value.length">{{ detail.targetFindings.value.length }}</span></h2><button type="button" class="p-block__more" :disabled="detail.checking.value" title="Compares the software versions seen here with NVD. Sends nothing to the target." @click="detail.checkVersions">{{ detail.checking.value ? 'Checking…' : 'Check versions for CVEs' }}</button></header>
            <p v-if="!detail.targetFindings.value.length" class="p-block__empty">Nothing found here yet.</p>
            <PSeverityBar v-if="open.length" class="p-target__mix" :findings="open" />
            <PFindingGroups v-if="detail.targetFindings.value.length" :findings="detail.targetFindings.value" @open="detail.inspectFinding" />
          </section>

          <section class="p-block">
            <header class="p-block__head"><h2>Latest scans</h2></header>
            <p v-if="!detail.targetScans.value.length" class="p-block__empty">Not scanned yet.</p>
            <template v-else>
              <PScanLines :scans="scans" in-target @open="detail.openScan" />
              <button v-if="scans.length < detail.targetScans.value.length" type="button" class="p-block__more" @click="all = true">Show all {{ detail.targetScans.value.length }}</button>
            </template>
          </section>
        </template>

        <PObjectNotes class="p-target__notes" kind="target" :id="target.id" :label="target.identifier" />
      </div>

      <aside class="p-target__side" aria-label="Properties">
        <PTargetProperties :target="target" :sites="detail.sites.value" />
        <PObjectAnnotations kind="target" :object-id="target.id" />
      </aside>
    </div>
  </div>
</template>

<style scoped>
.p-target__mix {
  margin: 8px 0 14px;
}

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
  max-width: calc(var(--page-list) + 2 * var(--page-x));
  padding: var(--page-top) var(--page-x) 64px;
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
  font-size: var(--t-2xl);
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

.p-target__back {
  grid-column: 1 / -1;
}

.p-target__start h2 {
  margin: 0;
  font-size: var(--t-lg);
  font-weight: 500;
}

.p-target__start p {
  max-width: 480px;
  margin: 6px 0 16px;
  font-size: var(--t-md);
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
    font-size: var(--t-2xl);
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
