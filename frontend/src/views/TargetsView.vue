<script setup lang="ts">
/**
 * Targets view: secondary nav with search and, once targets differ in
 * status, a filter by it; the active target's page, and the finding
 * inspector. Each target row has a
 * right-click menu (`PTargetNavRow`).
 */
import { computed, ref } from 'vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PTargetPage from '@/components/targets/PTargetPage.vue'
import PFindingInspector from '@/components/findings/PFindingInspector.vue'
import PTargetNavRow from '@/components/targets/PTargetNavRow.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'

type FilterKey = 'all' | 'active' | 'vulnerable' | 'archived'

const targets = useTargetsStore()
const vaults = useVaultsStore()
const ui = useUiStore()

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

const filtered = computed(() => {
  const query = search.value.trim().toLowerCase()

  return targets.items.filter((t) => {
    const matchesFilter = filter.value === 'all' || t.status.toLowerCase() === filter.value
    const matchesSearch = !query || t.identifier.toLowerCase().includes(query)

    return matchesFilter && matchesSearch
  })
})
</script>

<template>
  <PSecondaryNav
    title="Targets"
    :footer="filtered.length < targets.items.length ? `${filtered.length} of ${targets.items.length} targets` : undefined"
  >
    <template #action>
      <PIconButton tooltip="Add target" shortcut="N" @click="ui.open('target')">
        <PIcon name="plus" :size="14" />
      </PIconButton>
    </template>

    <PListFilter v-model:query="search" v-model:filter="filter" :choices="choices" placeholder="Filter targets…" />

    <PTargetNavRow v-for="t in filtered" :key="t.id" :target="t" :active="t.id === targets.activeId" />
  </PSecondaryNav>

  <PMainPanel>
    <Transition name="p-targets-swap" mode="out-in">
      <PTargetPage v-if="targets.active" :key="targets.active.id" :target="targets.active" />
      <PEmptyTorii as="h1"
        v-else-if="!vaults.active"
        title="Nothing here yet"
        hint="Set up a target in Overview first."
      />
      <PEmptyTorii as="h1"
        v-else-if="targets.ready && !targets.items.length"
        title="No targets yet"
        :hint="`Add a host, URL, or wildcard inside the scope of ${vaults.active.name}.`"
      >
        <template #action>
          <PButton variant="accent" @click="ui.open('target')">
            <template #icon><PIcon name="plus" :size="12" /></template>
            Add target
          </PButton>
        </template>
      </PEmptyTorii>
      <PEmptyTorii as="h1"
        v-else-if="targets.ready"
        title="Select a target"
        hint="Pick one from the list to see its scans and findings."
      />

      <div v-else class="p-targets__loading" role="status" aria-busy="true" aria-label="Loading">
        <span class="phantom-skeleton is-title" aria-hidden="true" />
        <span class="phantom-skeleton is-row" aria-hidden="true" />
        <span class="phantom-skeleton is-card" aria-hidden="true" />
      </div>
    </Transition>
  </PMainPanel>

  <PFindingInspector />
</template>

<style scoped>
.p-targets__loading {
  display: grid;
  gap: 18px;
  width: 100%;
  max-width: 1180px;
  margin: 0 auto;
  padding: 40px;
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
