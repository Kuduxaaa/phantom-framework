<script setup lang="ts">
/**
 * Programs: an optional connection to a bug bounty platform, for its
 * programs, their rules and their scope. Nothing else in Phantom needs
 * it. Without an account the page is the form that connects one.
 */

import { watchDebounced } from '@vueuse/core'
import { computed, onMounted, ref } from 'vue'
import type { BountyAccount } from '@/api/bountyTypes'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PPageHead from '@/components/molecules/PPageHead.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PProgramConnect from '@/components/programs/PProgramConnect.vue'
import PProgramDetail from '@/components/programs/PProgramDetail.vue'
import PProgramPicture from '@/components/programs/PProgramPicture.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { ACCOUNT_STATUS, platformLabel, programLine } from '@/utils/bounty'

const FILTERS = [
  { value: 'all', label: 'All programs' },
  { value: 'bounties', label: 'Pays bounties' },
  { value: 'open', label: 'Takes reports' },
]

const bounty = useBountyStore()
const vaults = useVaultsStore()
const ui = useUiStore()

const search = ref<string>('')
const filter = ref<string>('all')
const shown = ref<number | null>(null)
const adding = ref<boolean>(false)
const leaving = ref<BountyAccount | null>(null)
const loading = ref<boolean>(false)

const hint = computed<string>(() => (bounty.syncing ? 'Reading your programs…' : `${bounty.total.toLocaleString()} ${bounty.total === 1 ? 'program' : 'programs'}`))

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

function disconnect(): void {
  const account = leaving.value

  leaving.value = null

  if (account) {
    void attempt(() => bounty.disconnect(account.id))
  }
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

    <div v-else-if="!bounty.accounts.length" class="p-page">
      <div class="p-page__body p-programs is-connect">
        <PPageHead title="Programs" hint="Hunt on HackerOne or Bugcrowd? Bring your programs and their scope here. If not, skip this page, nothing else needs it." />
        <PProgramConnect class="p-programs__form" />
      </div>
    </div>

    <div v-else class="p-page">
      <div class="p-page__body p-programs">
        <PPageHead title="Programs" :hint="hint">
          <PButton variant="secondary" @click="adding = true"><template #icon><PIcon name="plus" :size="12" /></template>Add account</PButton>
        </PPageHead>

        <ul class="p-programs__accounts">
          <li v-for="account in bounty.accounts" :key="account.id">
            <span class="p-programs__dot" :class="{ 'is-bad': account.status !== 'connected' }" />
            <strong>{{ account.label }}</strong>
            <span :title="account.status_message ?? undefined">{{ account.status === 'connected' ? account.username : ACCOUNT_STATUS[account.status] }}</span>
            <PMoreMenu :label="`More for ${account.label}`">
              <DropdownMenuItem :disabled="bounty.syncing" @select="attempt(() => bounty.sync(account.id))">Read programs again</DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem @select="leaving = account">Disconnect…</DropdownMenuItem>
            </PMoreMenu>
          </li>
        </ul>

        <PListFilter v-model:query="search" v-model:filter="filter" class="p-programs__filter" :choices="FILTERS" placeholder="Find a program…" />

        <ul v-if="bounty.programs.length" class="p-programs__list">
          <li v-for="program in bounty.programs" :key="program.id">
            <button type="button" @click="shown = program.id">
              <PProgramPicture :program="program" />
              <span class="p-programs__name"><strong>{{ program.name }}</strong><small>{{ [platformLabel(program.provider), programLine(program)].filter(Boolean).join(' · ') }}</small></span>
              <em v-if="program.vault_id !== null && program.vault_id === vaults.activeId">In use</em>
              <PIcon name="chevron-right" :size="13" />
            </button>
          </li>
        </ul>
        <p v-else class="p-programs__none">{{ bounty.syncing ? 'Reading your programs…' : search || filter !== 'all' ? 'No program matches.' : 'This account sees no programs yet.' }}</p>

        <PButton v-if="bounty.programs.length < bounty.total" class="p-programs__more" variant="secondary" size="md" :disabled="loading" @click="more">{{ loading ? 'Loading…' : 'Show more' }}</PButton>
      </div>
    </div>

    <PComposer v-model:open="adding" title="Add account"><PProgramConnect @connected="adding = false" /></PComposer>

    <PComposer :open="leaving !== null" :title="`Disconnect ${leaving?.label ?? ''}?`" description="Its token and programs are removed from this machine. Your scope and findings stay." @update:open="(value) => !value && (leaving = null)">
      <template #footer>
        <PButton variant="ghost" size="md" @click="leaving = null">Cancel</PButton>
        <PButton variant="primary" size="md" @click="disconnect">Disconnect</PButton>
      </template>
    </PComposer>

    <PProgramDetail :program-id="shown" @close="shown = null" />
  </PMainPanel>
</template>

<style scoped>
.p-programs {
  --page-width: 860px;
}

.p-programs.is-connect {
  --page-width: 460px;
}

.p-programs__form {
  margin-top: 28px;
}

.p-programs__accounts {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-block: 20px 0;
  padding: 0;
  list-style: none;
}

.p-programs__accounts li {
  display: flex;
  align-items: center;
  gap: 8px;
  height: 38px;
  padding: 0 4px 0 12px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-programs__accounts strong {
  font-weight: 500;
  color: var(--fg);
}

.p-programs__dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--ok);
}

.p-programs__dot.is-bad {
  background: var(--warn);
}

.p-programs__filter {
  margin-block: 20px 8px;
  padding: 0;
}

.p-programs__filter :deep(.p-list-filter__field) {
  max-width: 320px;
}

.p-programs__list {
  margin-block: 0;
  padding: 0;
  list-style: none;
}

.p-programs__list button {
  display: flex;
  align-items: center;
  gap: 14px;
  width: calc(100% + 24px);
  min-height: 60px;
  margin-inline: -12px;
  padding: 0 12px;
  border-radius: var(--r-3);
  text-align: left;
  color: var(--fg-faint);
}

.p-programs__list button:hover {
  background: var(--hover);
}

.p-programs__name {
  flex: 1;
  min-width: 0;
  display: grid;
  gap: 1px;
}

.p-programs__name strong,
.p-programs__name small {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-programs__name strong {
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-programs__name small {
  font-size: 12.5px;
}

.p-programs__list em {
  flex-shrink: 0;
  padding: 2px 8px;
  border-radius: 99px;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  font-size: 12px;
  font-style: normal;
  color: var(--fg);
}

.p-programs__none {
  margin-block: 28px;
  font-size: 13.5px;
  color: var(--fg-subtle);
}

.p-programs__more {
  margin-top: 16px;
}
</style>
