<script setup lang="ts">
/**
 * Targets: a table of what is tested, the riskiest first, with search and, once targets
 * differ in status, a filter by it; at `/targets/:id` one target
 * (`PTargetPage`) with the finding inspector.
 */
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PGroupTabs from '@/components/shell/PGroupTabs.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PTargetPage from '@/components/targets/PTargetPage.vue'
import PFindingInspector from '@/components/findings/PFindingInspector.vue'
import PTargetRow from '@/components/targets/PTargetRow.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import { useRouteObject } from '@/composables/useRouteObject'
import { useShellPlace } from '@/composables/useShellPlace'
import { useFindingsStore } from '@/stores/findings'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Finding } from '@/types'
import { isOpenFinding } from '@/utils/findingView'
import { compareRisk } from '@/utils/risk'

type FilterKey = 'all' | 'active' | 'vulnerable' | 'archived'

const targets = useTargetsStore()
const findings = useFindingsStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()
const route = useRoute()
const router = useRouter()

const { view, group } = useShellPlace()

const { id, open } = useRouteObject('/targets', {
  exists: (targetId) => targets.byId(targetId) !== undefined,
  ready:  () => targets.ready,
  missing: (targetId) => `Target ${targetId} was not found`,
})

watch(id, (next) => targets.setActive(next), { immediate: true })

/**
 * A link to one finding (`/targets?finding=12`, and the old
 * `/findings?finding=12`) opens it on the page of its target.
 */
watch(() => [Number(route.query.finding), findings.items.length, route.path, targets.ready] as const, ([wanted]) => {
  const finding = wanted ? findings.items.find((item) => item.id === wanted) : undefined

  if (!finding || !targets.ready) {
    return
  }

  const path = targets.byId(finding.target_id) ? `/targets/${finding.target_id}` : '/targets'

  if (route.path !== path) {
    void router.replace({ path, query: route.query })
    return
  }

  findings.inspect(finding.id)
  void router.replace({ path, query: { ...route.query, finding: undefined } })
}, { immediate: true })

const shown = computed(() => (id.value === null ? undefined : targets.byId(id.value)))

/**
 * A linked finding is being looked up: the page waits, so the list does
 * not flash by on the way to its target.
 */
const arriving = computed<boolean>(() => {
  const wanted = Number(route.query.finding)

  return Boolean(wanted) && ((findings.loading && !findings.items.length) || findings.items.some((item) => item.id === wanted))
})

/**
 * The list is the page to show.
 */
const listed = computed<boolean>(() => targets.ready && id.value === null && !arriving.value)

const search = ref<string>('')
const filter = ref<FilterKey>('all')

const NAMES = { all: 'All targets', active: 'Active', vulnerable: 'Vulnerable', archived: 'Archived' }

/**
 * The statuses in use; no filter while every target has the same one.
 */
const choices = computed(() => {
  const used = (['active', 'vulnerable', 'archived'] as const)
    .map((value) => ({ value, label: NAMES[value], count: targets.items.filter((item) => item.status.toLowerCase() === value).length }))
    .filter((item) => item.count)

  return used.length > 1 ? [{ value: 'all', label: NAMES.all, count: targets.items.length }, ...used] : []
})

const openOf = computed<Map<number, Finding[]>>(() => new Map(targets.items.map((target) => [target.id, findings.byTarget(target.id).filter(isOpenFinding)])))
const most = computed<number>(() => Math.max(1, ...[...openOf.value.values()].map((items) => items.length)))

/**
 * The riskiest first; archived ones last.
 */
const ranked = computed(() => [...targets.items].sort((a, b) =>
  Number(a.status === 'ARCHIVED') - Number(b.status === 'ARCHIVED') || compareRisk(openOf.value.get(a.id) ?? [], openOf.value.get(b.id) ?? [])))

const filtered = computed(() => {
  const query = search.value.trim().toLowerCase()

  return ranked.value.filter((t) => {
    const matchesFilter = filter.value === 'all' || t.status.toLowerCase() === filter.value
    const matchesSearch = !query || t.identifier.toLowerCase().includes(query)

    return matchesFilter && matchesSearch
  })
})
</script>

<template>
  <PMainPanel>
    <div v-if="!shown && workspace.current && !listed" class="p-targets__loading" role="status" aria-busy="true" aria-label="Loading">
      <span class="phantom-skeleton is-title" aria-hidden="true" />
      <span class="phantom-skeleton is-row" aria-hidden="true" />
      <span class="phantom-skeleton is-card" aria-hidden="true" />
    </div>

    <Transition name="p-targets-swap" mode="out-in">
      <PTargetPage v-if="shown" :key="shown.id" :target="shown" />

      <div v-else-if="workspace.current && listed" key="list" class="p-page">
        <div class="p-page__body">
          <PPageHead title="Targets" :hint="!targets.items.length ? undefined : filtered.length < targets.items.length ? `${filtered.length} of ${targets.items.length}` : `${targets.items.length} added`">
            <template #tabs><PGroupTabs v-if="group" class="p-targets__tabs" :group="group" :view="view" /></template>
            <PButton v-if="targets.items.length" variant="primary" @click="ui.open('target')">
              <template #icon><PIcon name="plus" :size="12" /></template>
              Add target
            </PButton>
          </PPageHead>

          <PListFilter v-if="targets.items.length > 5 || choices.length" v-model:query="search" v-model:filter="filter" class="p-targets__filter" :choices="choices" placeholder="Filter targets…" />

          <PEmptyTorii v-if="!targets.items.length" as="h2" title="No targets yet" hint="Scan any address and it lands here, or add one by hand.">
            <template #action>
              <PButton variant="accent" @click="ui.open('target')">
                <template #icon><PIcon name="plus" :size="12" /></template>
                Add target
              </PButton>
            </template>
          </PEmptyTorii>

          <div v-else class="p-targets__table">
            <div class="p-targets__cols" aria-hidden="true"><span>Target</span><span class="is-risk">Risk</span><span>Open findings</span><span class="is-scans">Scans</span><span class="is-last">Last scanned</span></div>
            <PTargetRow v-for="t in filtered" :key="t.id" :target="t" :most="most" @open="open" />
            <p v-if="!filtered.length" class="p-block__empty">No target matches.</p>
          </div>
        </div>
      </div>

      <PEmptyTorii as="h1"
        v-else-if="!workspace.current"
        title="Nothing here yet"
        hint="Set up a target in Overview first."
      />
    </Transition>
  </PMainPanel>

  <PFindingInspector />
</template>

<style scoped>
.p-targets__tabs {
  width: 220px;
  margin: 0;
}

.p-targets__filter {
  max-width: 320px;
  margin-inline: 0;
  padding: 0;
}

.p-targets__table {
  --open-end: 16px;
  container-type: inline-size;
  margin-inline: -12px;
}

.p-targets__cols,
.p-targets__table :deep(.p-trow) {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 130px 200px 60px 110px;
  align-items: center;
  gap: 16px;
  padding: 0 12px;
  font-size: var(--t-base);
  font-variant-numeric: tabular-nums;
  color: var(--fg-subtle);
}

.p-targets__cols {
  height: 32px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

@container (max-width: 640px) {
  .p-targets__cols,
  .p-targets__table :deep(.p-trow) {
    grid-template-columns: minmax(0, 1fr) auto;
  }

  .p-targets__table :deep(.p-trow) {
    --open-end: 0;
  }

  .p-targets__table :deep(:is(.is-risk, .is-scans, .is-last)) {
    display: none;
  }
}

.p-targets__loading {
  display: grid;
  gap: 18px;
  width: 100%;
  max-width: calc(var(--page-list) + 2 * var(--page-x));
  padding: var(--page-top) var(--page-x);
}

.p-targets__loading .is-title {
  width: 280px;
  height: 34px;
  border-radius: var(--r-2);
}

.p-targets__loading .is-row {
  height: 70px;
  border-radius: var(--r-3);
}

.p-targets__loading .is-card {
  height: 260px;
  border-radius: var(--r-4);
}

.p-targets-swap-enter-active,
.p-targets-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur-slow) var(--ease-out);
}

.p-targets-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-targets-swap-leave-to {
  opacity: 0;
}
</style>
