<script setup lang="ts">
/**
 * The finding inspector: a resizable panel docked to the right of the
 * page it is opened from (Findings, Targets). It renders nothing while
 * no finding is inspected; Escape closes it. With `fill` it takes the
 * whole page instead.
 *
 * Tabs: overview (triage, annotations, description, source),
 * evidence, fix and timeline. Changes go straight to the findings store,
 * which saves them on the backend.
 */

import { onBeforeUnmount, onMounted, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PResizeHandle from '@/components/atoms/PResizeHandle.vue'
import PSeverityBadge from '@/components/atoms/PSeverityBadge.vue'
import PStatusPill from '@/components/atoms/PStatusPill.vue'
import PTargetTabs from '@/components/targets/PTargetTabs.vue'
import { useFindingInspector } from '@/composables/useFindingInspector'
import { useResizable } from '@/composables/useResizable'
import { fmtRel } from '@/utils/time'
import PFindingActions from './PFindingActions.vue'
import PFindingEvidence from './PFindingEvidence.vue'
import PFindingFix from './PFindingFix.vue'
import PFindingOverview from './PFindingOverview.vue'
import PFindingTimeline from './PFindingTimeline.vue'

type InspectorTab = 'overview' | 'evidence' | 'fix' | 'timeline'

interface Props {
  fill?: boolean
}

withDefaults(defineProps<Props>(), {
  fill: false,
})

const panel = useResizable('finding-inspector', { initial: 540, min: 400, max: 900 })
const state = useFindingInspector()

const tab = ref<InspectorTab>('overview')

watch(() => state.finding.value?.id, () => {
  tab.value = 'overview'
})

function onKey(event: KeyboardEvent): void {
  const target = event.target as HTMLElement | null

  const inLayer = target?.closest('input, textarea, select, [role="menu"], [role="listbox"], [role="dialog"]')

  if (event.key === 'Escape' && state.finding.value && !event.defaultPrevented && !inLayer) {
    state.close()
  }
}

onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <Transition name="p-finding-panel">
    <aside
      v-if="state.finding.value"
      class="p-finding-panel"
      :class="{ 'is-dragging': panel.dragging.value, 'is-fill': fill }"
      :style="{ width: `${panel.width.value}px` }"
      aria-label="Finding"
    >
      <PResizeHandle v-if="!fill" :panel="panel" edge="start" label="Resize finding inspector" />

      <header class="p-finding-panel__head">
        <div class="p-finding-panel__badges">
          <PSeverityBadge :level="state.finding.value.severity" />
          <PStatusPill :status="state.finding.value.status" />
          <span v-if="state.finding.value.cvss_score" class="p-finding-panel__mono">CVSS {{ state.finding.value.cvss_score }}</span>
          <span v-if="state.finding.value.cwe_id" class="p-finding-panel__mono">{{ state.finding.value.cwe_id }}</span>
          <a
            v-for="standard in state.finding.value.standards ?? []"
            :key="`${standard.framework}:${standard.id}`"
            class="p-finding-panel__mono p-finding-panel__standard"
            :href="standard.url"
            target="_blank"
            rel="noopener noreferrer"
            :title="`${standard.framework} ${standard.id}: ${standard.title} (a cross-reference, not a compliance statement)`"
          >{{ standard.framework.startsWith('OWASP') ? `OWASP ${standard.id.split(':')[0]}` : `PCI ${standard.id}` }}</a>
        </div>

        <PIconButton tooltip="Close" shortcut="esc" tooltip-position="left" @click="state.close">
          <PIcon name="close" :size="14" />
        </PIconButton>
      </header>

      <div class="p-finding-panel__title">
        <h2>{{ state.finding.value.title }}</h2>
        <p>
          <span v-if="state.finding.value.target_identifier" class="p-finding-panel__mono">{{ state.finding.value.target_identifier }}</span>
          <span>Recorded {{ fmtRel(state.finding.value.created_at) }}</span>
        </p>
      </div>

      <div class="p-finding-panel__tabs">
        <PTargetTabs
          v-model="tab"
          :tabs="[
            { id: 'overview', label: 'Overview' },
            { id: 'evidence', label: 'Evidence', count: state.finding.value.evidence?.total_matches || state.finding.value.evidence?.matches?.length || undefined },
            { id: 'fix', label: 'Fix' },
            { id: 'timeline', label: 'Timeline' },
          ]"
        />
      </div>

      <div class="p-finding-panel__body">
        <Transition name="p-finding-tab" mode="out-in">
          <PFindingOverview v-if="tab === 'overview'" :finding="state.finding.value" :state="state" />

          <PFindingEvidence v-else-if="tab === 'evidence'" :finding="state.finding.value" />

          <PFindingFix v-else-if="tab === 'fix'" :finding="state.finding.value" :state="state" />

          <PFindingTimeline v-else :finding="state.finding.value" />
        </Transition>
      </div>

      <PFindingActions :finding="state.finding.value" :state="state" />
    </aside>
  </Transition>
</template>

<style scoped>
.p-finding-panel {
  position: relative;
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  min-height: 0;
  margin: 6px 0 0 6px;
  border-radius: var(--r-4);
  background: var(--surface);
  box-shadow:
    inset 0 0 0 1px var(--line),
    var(--shadow-2);
  transition: width 320ms var(--ease-out);
}

.p-finding-panel.is-fill {
  flex: 1 1 0;
  min-width: 0;
}

.p-finding-panel.is-dragging {
  transition: none;
}

.p-finding-panel__head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 14px 16px 0 20px;
}

.p-finding-panel__badges {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.p-finding-panel__mono {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-subtle);
}

.p-finding-panel__standard {
  padding: 1px 6px;
  border-radius: var(--r-1);
  text-decoration: none;
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-finding-panel__standard:hover {
  color: var(--fg);
}

.p-finding-panel__title {
  padding: 12px 20px 4px;
}

.p-finding-panel__title h2 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.015em;
  line-height: 1.25;
  text-wrap: balance;
}

.p-finding-panel__title p {
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 6px 0 0;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-finding-panel__tabs {
  padding: 8px 20px 0;
}

.p-finding-panel__body {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 20px;
}

.p-finding-panel-enter-active,
.p-finding-panel-leave-active {
  transition:
    transform var(--dur-slow) var(--ease-out),
    opacity var(--dur-slow) var(--ease-out),
    margin var(--dur-slow) var(--ease-out);
}

.p-finding-panel-enter-from,
.p-finding-panel-leave-to {
  opacity: 0;
  transform: translateX(16px);
  margin-right: -32px;
}

.p-finding-tab-enter-active,
.p-finding-tab-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-finding-tab-enter-from {
  opacity: 0;
  transform: translateY(4px);
}

.p-finding-tab-leave-to {
  opacity: 0;
}

@media (max-width: 899.98px) {
  .p-finding-panel {
    position: fixed;
    inset: 0 0 0 auto;
    z-index: 46;
    width: min(480px, 100vw) !important;
    margin: 0;
    border-radius: 0;
    box-shadow: -24px 0 80px var(--shade-6);
  }

  .p-finding-panel > .p-resize-handle {
    display: none;
  }
}
</style>
