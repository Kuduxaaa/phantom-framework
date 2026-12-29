<script setup lang="ts">
/**
 * Programs: the bug bounty programs of the connected platforms as cards,
 * with their rewards and rules one click away. Optional, nothing else in
 * Phantom needs it. The accounts are managed in Settings › Programs, and
 * the page is there once one is connected (`useModules`).
 */

import { watchDebounced } from '@vueuse/core'
import { computed, onMounted, ref } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import type { BountyProgram } from '@/api/bountyTypes'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PProgramDetail from '@/components/programs/PProgramDetail.vue'
import PProgramPicture from '@/components/programs/PProgramPicture.vue'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { ACCOUNT_STATUS, platformLabel } from '@/utils/bounty'

const FILTERS = [
  { value: 'all', label: 'All programs' },
  { value: 'bounties', label: 'Pays bounties' },
  { value: 'open', label: 'Takes reports' },
]

const SETTINGS = { path: '/settings', query: { section: 'programs' } }

const bounty = useBountyStore()
const ui = useUiStore()
const router = useRouter()

const search = ref<string>('')
const filter = ref<string>('all')
const shown = ref<number | null>(null)
const loading = ref<boolean>(false)

const hint = computed<string>(() => (bounty.syncing ? 'Reading your programs…' : `${bounty.total.toLocaleString()} ${bounty.total === 1 ? 'program' : 'programs'}`))
const broken = computed(() => bounty.accounts.filter((account) => account.status !== 'connected' && account.status !== 'unknown'))

/**
 * The programs with the one in use first.
 */
const cards = computed<BountyProgram[]>(() => [...bounty.programs.filter((program) => program.in_use), ...bounty.programs.filter((program) => !program.in_use)])

async function attempt(work: () => Promise<unknown>): Promise<void> {
  try {
    await work()
  } catch (error) {
    ui.fail(error)
  }
}

async function more(): Promise<void> {
  loading.value = true
  await attempt(bounty.more)
  loading.value = false
}

watchDebounced([search, filter], () => attempt(() => bounty.search({
  search:      search.value.trim() || undefined,
  bounties:    filter.value === 'bounties' ? true : undefined,
  submissions: filter.value === 'open' ? 'open' : undefined,
})), { debounce: 220 })

onMounted(() => attempt(bounty.load))
</script>

<template>
  <PMainPanel>
    <div v-if="!bounty.ready" class="p-page" role="status" aria-busy="true" aria-label="Loading" />

    <div v-else class="p-page">
      <div class="p-page__body p-programs">
        <PPageHead title="Programs" :hint="hint">
          <PButton variant="secondary" @click="router.push(SETTINGS)">Manage accounts</PButton>
        </PPageHead>

        <p v-for="account in broken" :key="account.id" class="p-programs__broken" role="alert">
          {{ account.label }}: {{ ACCOUNT_STATUS[account.status] }}. <RouterLink :to="SETTINGS">Fix it in Settings</RouterLink>
        </p>

        <PListFilter v-model:query="search" v-model:filter="filter" class="p-programs__filter" :choices="FILTERS" placeholder="Find a program…" />

        <ul v-if="cards.length" class="p-programs__grid">
          <li v-for="program in cards" :key="program.id">
            <button type="button" :class="{ 'is-used': program.in_use }" @click="shown = program.id">
              <span class="p-programs__top">
                <PProgramPicture :program="program" :size="44" />
                <em v-if="program.in_use"><PIcon name="check" :size="11" /> In use</em>
              </span>
              <strong>{{ program.name }}</strong>
              <small>{{ platformLabel(program.provider) }}</small>
              <span class="p-programs__tags">
                <i v-if="program.offers_bounties" class="is-paid">Pays bounties</i>
                <i v-else-if="program.offers_bounties === false">No bounty</i>
                <i v-if="program.visibility === 'private' || program.visibility === 'invited'">Private</i>
                <i v-if="program.submissions === 'paused' || program.submissions === 'closed'" class="is-shut">{{ program.submissions === 'paused' ? 'Paused' : 'Closed' }}</i>
              </span>
            </button>
          </li>
        </ul>
        <p v-else class="p-programs__none">{{ bounty.syncing ? 'Reading your programs…' : search || filter !== 'all' ? 'No program matches.' : 'This account sees no programs yet.' }}</p>

        <PButton v-if="bounty.programs.length < bounty.total" class="p-programs__more" variant="secondary" size="md" :disabled="loading" @click="more">{{ loading ? 'Loading…' : 'Show more' }}</PButton>
      </div>
    </div>

    <PProgramDetail :program-id="shown" @close="shown = null" />
  </PMainPanel>
</template>

<style scoped>
.p-programs {
  --page-width: var(--page-list);
}

.p-programs__broken {
  margin-block: 16px 0;
  font-size: var(--t-base);
  color: var(--warn);
}

.p-programs__broken a {
  text-decoration: underline;
}

.p-programs__filter {
  margin-block: 20px 16px;
  padding: 0;
}

.p-programs__filter :deep(.p-list-filter__field) {
  max-width: 320px;
}

.p-programs__grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(228px, 1fr));
  gap: 12px;
  margin-block: 0;
  padding: 0;
  list-style: none;
}

.p-programs__grid button {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  width: 100%;
  height: 100%;
  padding: 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  text-align: left;
  color: var(--fg-faint);
  transition:
    background-color var(--dur-fast) var(--ease),
    box-shadow var(--dur-fast) var(--ease);
}

.p-programs__grid button:hover {
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-programs__grid button.is-used {
  box-shadow: inset 0 0 0 1px var(--accent);
}

.p-programs__top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  width: 100%;
  margin-bottom: 14px;
}

.p-programs__top em {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: var(--t-sm);
  font-style: normal;
  color: var(--fg);
}

.p-programs__grid strong {
  max-width: 100%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-programs__grid small {
  margin-top: 2px;
  font-size: var(--t-base);
}

.p-programs__tags {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 14px;
}

.p-programs__tags i {
  padding: 2px 8px;
  border-radius: var(--r-1);
  background: var(--hover);
  font-size: var(--t-sm);
  font-style: normal;
  color: var(--fg-subtle);
}

.p-programs__tags .is-paid {
  color: var(--ok);
}

.p-programs__tags .is-shut {
  color: var(--warn);
}

.p-programs__none {
  margin-block: 28px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-programs__more {
  margin-top: 16px;
}
</style>
