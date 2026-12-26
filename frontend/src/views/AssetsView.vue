<script setup lang="ts">
/**
 * Assets: everything the workspace's research has seen (hosts, services,
 * endpoints, technologies), built from the proxy, scans, findings,
 * targets and imports, listed by site. The sidebar picks a type; the page has search, a
 * filter menu (review, scope, order) and Discover, which looks for more.
 * Research recorded since the last visit is read in when the page opens.
 * Ctrl/Shift selection reviews many at once; the inspector is on the
 * right. The Graph view draws the same filtered assets with their
 * relations (`PAssetGraph`). Discovery never grants testing permission:
 * scope stays where the workspace's scope puts it.
 */

import PTableStatus from '@/components/table/PTableStatus.vue'
import { computed, ref, watch } from 'vue'
import { watchDebounced } from '@vueuse/core'
import { useRouter } from 'vue-router'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSearchInput from '@/components/atoms/PSearchInput.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PAssetProviders from '@/components/assets/PAssetProviders.vue'
import PAssetRecheck from '@/components/assets/PAssetRecheck.vue'
import PAssetGraph from '@/components/assets/PAssetGraph.vue'
import PAssetImport from '@/components/assets/PAssetImport.vue'
import PAssetInspector from '@/components/assets/PAssetInspector.vue'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { useAssetDiscovery } from '@/composables/useAssetDiscovery'
import { useAssetTransfer } from '@/composables/useAssetTransfer'
import PAssetTable from '@/components/assets/PAssetTable.vue'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import type { AssetQuery, AssetReview, AssetScope, AssetSort, AssetSummary, AssetType, GraphViewState } from '@/api/assetTypes'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useAssetsStore } from '@/stores/assets'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { clicked, emptySelection, type SelectionState } from '@/utils/findingSelection'
import type { AssetAction } from '@/utils/menus/asset'

const TYPES: { value: AssetType; label: string }[] = [
  { value: 'domain',         label: 'Domains' },
  { value: 'subdomain',      label: 'Subdomains' },
  { value: 'ip',             label: 'IP addresses' },
  { value: 'service',        label: 'Services' },
  { value: 'endpoint',       label: 'Endpoints' },
  { value: 'parameter',      label: 'Parameters' },
  { value: 'api',            label: 'APIs' },
  { value: 'websocket',      label: 'WebSockets' },
  { value: 'technology',     label: 'Technologies' },
  { value: 'certificate',    label: 'Certificates' },
  { value: 'email',          label: 'Email addresses' },
  { value: 'repository',     label: 'Repositories' },
  { value: 'cloud_resource', label: 'Cloud resources' },
]
const REVIEWS = [
  { value: 'all',        label: 'All' },
  { value: 'discovered', label: 'Not reviewed' },
  { value: 'accepted',   label: 'Accepted' },
  { value: 'ignored',    label: 'Ignored' },
]
const SCOPES = [
  { value: 'all',     label: 'All' },
  { value: 'in',      label: 'In scope' },
  { value: 'out',     label: 'Out of scope' },
  { value: 'unknown', label: 'Unknown' },
]
const LOOKS = [
  { key: 'subdomains',   label: 'Subdomains',    hint: 'Common names under in-scope domains' },
  { key: 'services',     label: 'Web services',  hint: 'What in-scope hosts run' },
  { key: 'ports',        label: 'Open ports',    hint: 'Common TCP ports of in-scope hosts' },
  { key: 'certificates', label: 'Certificates',  hint: 'TLS certificates and the names in them' },
  { key: 'websockets',   label: 'WebSockets',    hint: 'Handshakes on common paths' },
  { key: 'names',        label: 'Addresses',     hint: 'Where in-scope names point' },
  { key: 'scripts',      label: 'Script endpoints', hint: 'Paths named in captured JavaScript' },
] as const
const SORTS: { value: AssetSort; label: string }[] = [
  { value: 'last_seen', label: 'Last seen' },
  { value: 'first_seen', label: 'First seen' },
  { value: 'value', label: 'Value' },
  { value: 'confidence', label: 'Confidence' },
  { value: 'observations', label: 'Most observed' },
]

const assets = useAssetsStore()
const targets = useTargetsStore()
const workspace = useWorkspaceStore()
const ui = useUiStore()
const menu = useObjectMenu()
const router = useRouter()

const type = ref<string>('all')
const review = ref<string>('all')
const scope = ref<string>('all')
const sort = ref<AssetSort>('last_seen')
const search = ref<string>('')
const typed = ref<string>('')
const picked = ref<SelectionState>(emptySelection())
const syncing = ref<boolean>(false)
const mode = ref<'list' | 'graph'>('list')
const importing = ref<boolean>(false)
const looking = ref<boolean>(false)
const rechecking = ref<boolean>(false)

const transfer = useAssetTransfer(() => query.value)
const { discovering, resolveNames, collectCertificates, findWebSockets, probeServices, scanPorts, findSubdomains, analyzeScripts } = useAssetDiscovery()

const FINDERS: Record<(typeof LOOKS)[number]['key'], () => unknown> = {
  subdomains:   findSubdomains,
  services:     probeServices,
  ports:        scanPorts,
  certificates: collectCertificates,
  websockets:   findWebSockets,
  names:        resolveNames,
  scripts:      analyzeScripts,
}

const MODES: { value: 'list' | 'graph'; label: string }[] = [{ value: 'list', label: 'List' }, { value: 'graph', label: 'Graph' }]

const graphFilters = computed(() => {
  const { sort: _sort, ...filters } = query.value

  return filters
})

watchDebounced(search, (value) => (typed.value = value), { debounce: 250 })

const query = computed<AssetQuery>(() => ({
  type:   type.value === 'all' ? undefined : [type.value as AssetType],
  review: review.value === 'all' ? undefined : [review.value as AssetReview],
  scope:  scope.value === 'all' ? undefined : [scope.value as AssetScope],
  search: typed.value.trim() || undefined,
  sort:   sort.value,
}))

watch([query, () => workspace.ready], () => {
  picked.value = emptySelection()
  assets.setQuery(query.value)
}, { immediate: true })

const types = computed(() => TYPES.map((item) => ({ ...item, count: assets.counts?.by_type?.[item.value] ?? 0 })).filter((item) => item.count || item.value === type.value))
const typeLabel = computed<string>(() => TYPES.find((item) => item.value === type.value)?.label ?? 'All assets')
const narrowed = computed<boolean>(() => review.value !== 'all' || scope.value !== 'all')

const filters = computed(() => [
  { key: 'review', label: 'Review', model: review, options: REVIEWS },
  { key: 'scope',  label: 'Scope',  model: scope,  options: SCOPES },
  { key: 'sort',   label: 'Order',  model: sort,   options: SORTS },
])

/**
 * Read research recorded since the last visit, without a word: the list
 * follows by itself when something is new.
 */
watch(() => workspace.ready, (id) => {
  if (id !== null) {
    void assets.sync().catch(() => undefined)
  }
}, { immediate: true })

/**
 * Take the page filters of a saved graph view.
 */
function applyView(state: GraphViewState): void {
  type.value = state.type?.[0] ?? 'all'
  review.value = state.review?.[0] ?? 'all'
  scope.value = state.scope?.[0] ?? 'all'
  search.value = state.search ?? ''
  typed.value = search.value
}

async function attempt(action: () => Promise<unknown>): Promise<void> {
  try {
    await action()
  } catch (error) {
    ui.fail(error)
  }
}

function sync(): Promise<void> {
  syncing.value = true

  return attempt(async () => {
    const created = await assets.sync()

    ui.notify(created ? `${created} new ${created === 1 ? 'asset' : 'assets'} from recorded research` : 'Inventory is up to date')
  }).finally(() => (syncing.value = false))
}

function bulk(decision: AssetReview): Promise<void> {
  const ids = [...picked.value.ids]

  return attempt(async () => {
    const updated = await assets.review(ids, decision)

    ui.notify(`${updated} ${updated === 1 ? 'asset' : 'assets'} marked ${decision}`)
    picked.value = emptySelection()
  })
}

/**
 * Go to the target an asset already is, or offer to add it as one.
 */
function asTarget(asset: AssetSummary): void {
  const target = targets.named(asset.value)

  if (target) {
    void router.push(`/targets/${target.id}`)
  } else {
    ui.open('target', { identifier: asset.value, type: asset.type === 'ip' ? 'NETWORK' : 'WEB' })
  }
}

function chosen(asset: AssetSummary): number[] {
  return picked.value.ids.has(asset.id) ? [...picked.value.ids] : [asset.id]
}

function run(asset: AssetSummary, action: AssetAction): void {
  switch (action) {
    case 'open':    void attempt(() => assets.open(asset.id)); break
    case 'accept':  void attempt(() => assets.review(chosen(asset), 'accepted')); break
    case 'ignore':  void attempt(() => assets.review(chosen(asset), 'ignored')); break
    case 'reset':   void attempt(() => assets.review(chosen(asset), 'discovered')); break
    case 'target':  asTarget(asset); break
    case 'history': void router.push({ path: '/proxy', query: { tool: 'history', host: asset.host ?? undefined } }); break
    case 'copy':    void menu.copy(asset.value, 'Value copied'); break
    case 'delete':  void attempt(() => assets.remove(asset.id)); break
  }
}
</script>

<template>
  <PSecondaryNav title="Assets">
    <nav aria-label="Asset types" class="p-assets__types">
      <PNavRow label="All assets" :active="type === 'all'" @click="type = 'all'">
        <template v-if="assets.counts?.total" #trailing>{{ assets.counts.total.toLocaleString() }}</template>
      </PNavRow>
      <PNavRow v-for="item in types" :key="item.value" :label="item.label" :active="type === item.value" @click="type = item.value">
        <template #trailing>{{ item.count.toLocaleString() }}</template>
      </PNavRow>
    </nav>
  </PSecondaryNav>

  <PMainPanel>
    <div class="p-assets" :class="{ 'has-inspector': assets.detail }">
      <section class="p-assets__main">
        <header class="p-assets__head">
          <h1>{{ typeLabel }}</h1>
          <div class="p-assets__actions">
            <PMoreMenu @open="transfer.loadPolicy()">
              <DropdownMenuItem :disabled="syncing || !workspace.current" @select="sync">Read new research</DropdownMenuItem>
              <DropdownMenuItem :disabled="!workspace.current" @select="importing = true">Import…</DropdownMenuItem>
              <DropdownMenuItem :disabled="!workspace.current" @select="looking = true">Look up in public records…</DropdownMenuItem>
              <DropdownMenuItem :disabled="!workspace.current" @select="rechecking = true">Discover on a schedule…</DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuSub>
                <DropdownMenuSubTrigger :disabled="transfer.busy.value || !workspace.current">Export</DropdownMenuSubTrigger>
                <DropdownMenuSubContent>
                  <DropdownMenuItem @select="transfer.exportAs('json', false)">JSON, secrets masked</DropdownMenuItem>
                  <DropdownMenuItem @select="transfer.exportAs('csv', false)">CSV, secrets masked</DropdownMenuItem>
                  <DropdownMenuItem @select="transfer.exportAs('cyclonedx', false)">CycloneDX BOM, secrets masked</DropdownMenuItem>
                  <DropdownMenuItem v-if="transfer.canReveal.value" @select="transfer.exportAs('json', true)">JSON as recorded</DropdownMenuItem>
                  <DropdownMenuItem v-if="transfer.canReveal.value" @select="transfer.exportAs('csv', true)">CSV as recorded</DropdownMenuItem>
                </DropdownMenuSubContent>
              </DropdownMenuSub>
            </PMoreMenu>
            <DropdownMenu>
              <DropdownMenuTrigger as-child>
                <PButton variant="primary" :disabled="discovering || !workspace.current">{{ discovering ? 'Discovering…' : 'Discover' }}</PButton>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" class="w-72">
                <DropdownMenuItem v-for="look in LOOKS" :key="look.key" @select="FINDERS[look.key]()">
                  <span class="p-assets__look"><strong>{{ look.label }}</strong><span>{{ look.hint }}</span></span>
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        <div class="p-assets__toolbar">
          <PSearchInput v-model="search" class="p-assets__search" placeholder="Search assets" />
          <DropdownMenu>
            <DropdownMenuTrigger as-child>
              <button type="button" class="p-assets__filter" :class="{ 'is-on': narrowed }" aria-label="Filter and order" title="Filter and order"><PIcon name="filter" :size="14" /></button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" class="w-56">
              <template v-for="(filter, index) in filters" :key="filter.key">
                <DropdownMenuSeparator v-if="index" />
                <DropdownMenuLabel>{{ filter.label }}</DropdownMenuLabel>
                <DropdownMenuRadioGroup :model-value="filter.model.value" @update:model-value="(value) => (filter.model.value = String(value) as AssetSort)">
                  <DropdownMenuRadioItem v-for="option in filter.options" :key="option.value" :value="option.value" @select.prevent>{{ option.label }}</DropdownMenuRadioItem>
                </DropdownMenuRadioGroup>
              </template>
            </DropdownMenuContent>
          </DropdownMenu>
          <template v-if="picked.ids.size && mode === 'list'">
            <span class="p-assets__picked">{{ picked.ids.size }} selected</span>
            <PButton variant="ghost" size="sm" @click="bulk('accepted')">Accept</PButton>
            <PButton variant="ghost" size="sm" @click="bulk('ignored')">Ignore</PButton>
            <PButton variant="ghost" size="sm" @click="picked = emptySelection()">Clear</PButton>
          </template>
          <PSegmented v-model="mode" class="p-assets__mode" :options="MODES" label="Show assets as" />
        </div>

        <PAssetGraph v-if="mode === 'graph'" :filters="graphFilters" :active="assets.openId" @open="(id) => attempt(() => assets.open(id))" @filters="applyView" />

        <PTableStatus
          v-if="mode === 'list'"
          :loading="assets.loading"
          :count="assets.items.length"
          :error="assets.error"
          :empty-title="assets.counts?.total ? 'Nothing matches' : 'No assets yet'"
          :empty-hint="assets.counts?.total ? 'Clear the search or the filters.' : 'Browse through the proxy or run a scan: every host, endpoint and technology it meets is listed here.'"
          @retry="attempt(assets.load)"
        >
          <div class="p-assets__card">
            <PAssetTable
              :assets="assets.items"
              :open-id="assets.openId"
              :selected="picked.ids"
              :typed="type === 'all'"
              :grouped="type === 'all' || type === 'endpoint' || type === 'parameter'"
              :partial="assets.next !== null"
              @open="(asset) => attempt(() => assets.open(asset.id))"
              @pick="(asset, order, shift) => (picked = clicked(picked, asset.id, order, shift))"
              @action="run"
            />
            <button v-if="assets.next" type="button" class="p-assets__more" :disabled="assets.loading" @click="attempt(assets.loadMore)">Load more</button>
          </div>
        </PTableStatus>
      </section>

      <PAssetInspector v-if="assets.detail" :asset="assets.detail" @review="(value) => attempt(() => assets.review([assets.detail!.id], value))" @fields="(value) => attempt(() => assets.setFields(assets.detail!.id, value))" @ownership="(value) => attempt(() => assets.setOwnership(assets.detail!.id, value))" @close="assets.open(null)" />
    </div>
  </PMainPanel>

  <PComposer v-model:open="looking" title="Look up in public records" description="Reads what third parties already recorded about a domain. Nothing is sent to the target.">
    <PAssetProviders @done="() => assets.load()" @cancel="looking = false" />
  </PComposer>

  <PComposer v-model:open="rechecking" title="Discover on a schedule" description="Repeats the steps you choose and lists what is new.">
    <PAssetRecheck v-if="workspace.ready" @ran="() => assets.load()" @cancel="rechecking = false" />
  </PComposer>

  <PComposer v-model:open="importing" title="Import assets" description="From a list, a zone file, a scanner's output or an API description. You see what it adds first." size="lg">
    <PAssetImport
      :run="transfer.importText"
      @done="(created) => { importing = false; ui.notify(`Imported ${created} new ${created === 1 ? 'asset' : 'assets'}`); assets.load() }"
      @cancel="importing = false"
    />
  </PComposer>
</template>

<style scoped src="./assets-view.css"></style>
