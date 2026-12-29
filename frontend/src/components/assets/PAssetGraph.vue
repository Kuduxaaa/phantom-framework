<script setup lang="ts">
/**
 * The asset graph: hosts, services, endpoints, technologies and the
 * findings and targets they relate to, as a force layout on a canvas
 * (`useForceGraph`): drag to pan, wheel or the buttons to zoom, Fit to
 * frame it. The page's filters choose the assets; a click on an asset
 * opens it in the inspector, Shift+click focuses the graph on it (its
 * neighbourhood to the chosen depth). Highlight marks matching labels.
 * The graph reads stored relations only: expanding a node never sends
 * anything. A cut graph says so. Layouts: force, by domain (nodes
 * pulled together per registrable domain) and, when focused, rings by
 * distance from the focused asset. Saved views keep all of that under a
 * name in the workspace, and Snapshot downloads the graph as it is, with
 * what was asked, as JSON with credentials masked.
 */

import { computed, ref, shallowRef, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { API_BASE } from '@/api/http'
import { assetsApi } from '@/api/resources'
import PAssetGraphViews from './PAssetGraphViews.vue'
import type { AssetGraph, AssetGraphQuery, GraphView, GraphViewState } from '@/api/assetTypes'
import { useForceGraph, type ForceLayout } from '@/composables/useForceGraph'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { buildAssetGraph, colourOfNode, edgesOf, legendOf, type AssetPoint } from '@/utils/assets/graph'
import { fmtRel } from '@/utils/time'

interface Props {
  filters: AssetGraphQuery
  active:  number | null
}

const props = defineProps<Props>()

const emit = defineEmits<{ open: [assetId: number]; filters: [state: GraphViewState] }>()

const DEPTHS: { value: '1' | '2' | '3'; label: string }[] = [{ value: '1', label: '1' }, { value: '2', label: '2' }, { value: '3', label: '3' }]

const ui = useUiStore()
const workspace = useWorkspaceStore()

const canvas = ref<HTMLCanvasElement | null>(null)
const graph = shallowRef<AssetGraph | null>(null)
const focus = ref<{ id: number; label: string } | null>(null)
const depth = ref<'1' | '2' | '3'>('1')
const findings = ref<boolean>(true)
const targets = ref<boolean>(false)
const search = ref<string>('')
const loading = ref<boolean>(false)
const layout = ref<ForceLayout>('force')
const current = ref<GraphView | null>(null)

/**
 * What the graph shows now, as a view state.
 */
const viewState = computed<GraphViewState>(() => ({
  type:             (props.filters.type as string[] | undefined) ?? null,
  review:           (props.filters.review as string[] | undefined) ?? null,
  scope:            (props.filters.scope as string[] | undefined) ?? null,
  search:           props.filters.search ?? null,
  focus:            focus.value?.id ?? null,
  focus_label:      focus.value?.label ?? null,
  depth:            Number(depth.value),
  include_findings: findings.value,
  include_targets:  targets.value,
  layout:           layout.value,
  highlight:        search.value || null,
}))

/**
 * Show a saved view: the page takes its filters, the graph the rest.
 */
function apply(view: GraphView | null): void {
  current.value = view

  if (!view) return

  const state = view.state

  emit('filters', state)
  focus.value = state.focus ? { id: state.focus, label: state.focus_label ?? `asset ${state.focus}` } : null
  depth.value = String(state.depth ?? 1) as '1' | '2' | '3'
  findings.value = state.include_findings ?? true
  targets.value = state.include_targets ?? false
  search.value = state.highlight ?? ''
  layout.value = state.layout === 'radial' && !state.focus ? 'force' : (state.layout ?? 'force')
}

/**
 * Where the snapshot of what the graph shows downloads from.
 */
const snapshotUrl = computed<string>(() => {
  const path = `${API_BASE}/assets/graph/snapshot`
  const params = new URLSearchParams()

  for (const [key, value] of Object.entries({ ...(focus.value ? {} : props.filters) })) {
    if (Array.isArray(value)) value.forEach((item) => params.append(key, String(item)))
    else if (value !== undefined && value !== null && value !== '') params.append(key, String(value))
  }

  if (focus.value) {
    params.set('focus', String(focus.value.id))
    params.set('depth', depth.value)
  }

  params.set('include_findings', String(findings.value))
  params.set('include_targets', String(targets.value))
  params.set('reveal', 'false')

  if (current.value) params.set('view', current.value.name)

  const query = params.toString()

  return `${path}?${query}`
})

const LAYOUTS = computed<{ value: ForceLayout; label: string }[]>(() => [
  { value: 'force', label: 'Force' },
  { value: 'grouped', label: 'By domain' },
  ...(focus.value ? [{ value: 'radial' as const, label: 'Rings' }] : []),
])

watch(focus, (value) => {
  if (!value && layout.value === 'radial') layout.value = 'force'
})

const view = computed(() => (graph.value ? buildAssetGraph(graph.value, search.value) : null))
const activeKey = computed<string | null>(() => (props.active === null ? null : `asset:${props.active}`))
const legend = computed(() => (graph.value ? legendOf(graph.value) : []))
const matches = computed<number>(() => view.value?.points.filter((point) => point.match).length ?? 0)

async function load(): Promise<void> {
  if (!workspace.ready) {
    graph.value = null

    return
  }

  loading.value = true

  try {
    graph.value = await assetsApi.graph({
      ...(focus.value ? {} : props.filters),
      focus:            focus.value?.id,
      depth:            focus.value ? Number(depth.value) : undefined,
      include_findings: findings.value,
      include_targets:  targets.value,
    })
  } catch (error) {
    ui.fail(error)
  } finally {
    loading.value = false
  }
}

function open(point: AssetPoint, shift: boolean): void {
  if (point.node.kind !== 'asset' || point.node.missing) {
    return
  }

  if (shift) {
    focus.value = { id: point.node.object_id, label: point.node.label }

    return
  }

  emit('open', point.node.object_id)
}

const { hovered, zoom, fit, zoomBy, onDown, onMove, onUp, onWheel, leave } = useForceGraph<AssetPoint>({
  canvas,
  view,
  active:     activeKey,
  open,
  colourOf:   (point) => colourOfNode(point.node),
  earlyLabel: (point) => point.node.kind !== 'asset' || point.node.type === 'domain' || point.node.type === 'subdomain',
  layout,
  levelOf:    (point) => point.node.level,
  groupOf:    (point) => point.node.group,
})

watch([() => props.filters, focus, depth, findings, targets, () => workspace.ready], () => void load(), { immediate: true, deep: true })
</script>

<template>
  <section class="p-graph p-asset-graph" aria-label="Asset graph">
    <canvas
      ref="canvas"
      class="p-graph__canvas"
      :class="{ 'is-pointing': hovered }"
      role="img"
      :aria-label="`Graph of ${view?.points.length ?? 0} assets, findings and targets with ${view?.lines.length ?? 0} relations`"
      @pointerdown="onDown"
      @pointermove="onMove"
      @pointerup="onUp"
      @pointerleave="leave"
      @wheel.prevent="onWheel"
    />

    <header class="p-graph__bar">
      <div class="p-graph__title">
        <h2>{{ focus ? focus.label : 'Graph' }}</h2>
        <span v-if="view">{{ view.points.length }} nodes · {{ view.lines.length }} relations</span>
      </div>

      <label class="p-graph__search">
        <PIcon name="search" :size="13" />
        <input v-model="search" type="search" placeholder="Highlight…" aria-label="Highlight nodes by name" />
        <span v-if="search" class="p-graph__found">{{ matches }}</span>
      </label>

      <PSegmented v-model="layout" :options="LAYOUTS" label="Layout" />

      <PAssetGraphViews :state="viewState" :current="current" @apply="apply" />

      <a class="p-graph__snapshot" :href="snapshotUrl" download title="Download the graph as JSON, credentials masked">
        <PIcon name="download" :size="12" />
        Snapshot
      </a>

      <template v-if="focus">
        <PSegmented v-model="depth" :options="DEPTHS" label="Depth around the focused asset" />
        <button type="button" class="p-graph__close" title="Show the filtered assets again" aria-label="Clear focus" @click="focus = null">
          <PIcon name="close" :size="14" />
        </button>
      </template>
    </header>

    <div class="p-graph__legend" role="group" aria-label="Legend and what to include">
      <span v-for="item in legend" :key="item.label" class="p-graph__kind is-static">
        <i :style="{ background: `var(${item.colour})` }" />{{ item.label }}
      </span>
      <span class="p-graph__sep" aria-hidden="true" />
      <button type="button" class="p-graph__kind" :class="{ 'is-off': !findings }" :aria-pressed="findings" @click="findings = !findings">Findings</button>
      <button type="button" class="p-graph__kind" :class="{ 'is-off': !targets }" :aria-pressed="targets" @click="targets = !targets">Targets</button>
    </div>

    <div class="p-graph__zoom">
      <button type="button" aria-label="Zoom out" title="Zoom out" @click="zoomBy(1 / 1.3)">−</button>
      <span>{{ Math.round(zoom * 100) }}%</span>
      <button type="button" aria-label="Zoom in" title="Zoom in" @click="zoomBy(1.3)">+</button>
      <button type="button" class="p-graph__fit" title="Fit everything" @click="fit">Fit</button>
    </div>

    <Transition name="p-graph-card">
      <aside v-if="hovered" class="p-graph__card">
        <span class="p-graph__card-kind"><i :style="{ background: `var(${colourOfNode(hovered.node)})` }" />{{ hovered.node.kind === 'asset' ? (hovered.node.type ?? 'asset').replace('_', ' ') : hovered.node.kind }}</span>
        <strong>{{ hovered.label }}</strong>
        <span v-if="hovered.node.kind === 'asset'">{{ hovered.node.review }} · {{ hovered.node.scope === 'in' ? 'in scope' : hovered.node.scope === 'out' ? 'out of scope' : 'scope unknown' }} · {{ hovered.degree }} relations</span>
        <span v-else-if="hovered.node.kind === 'finding'">{{ hovered.node.severity }} · {{ hovered.node.status }}</span>
        <ul v-if="graph && edgesOf(graph, hovered.key).lines.length" class="p-asset-graph__edges">
          <li v-for="(edge, index) in edgesOf(graph, hovered.key).lines" :key="index">
            {{ edge.direction === 'out' ? '→' : '←' }} {{ edge.relation }} <strong>{{ edge.peer }}</strong>
            <small>{{ Math.round(edge.confidence * 100) }}% · {{ edge.sources }} · {{ fmtRel(new Date(edge.lastSeen)) }}</small>
          </li>
          <li v-if="edgesOf(graph, hovered.key).more"><small>and {{ edgesOf(graph, hovered.key).more }} more</small></li>
        </ul>
        <span v-if="hovered.node.kind === 'asset' && !hovered.node.missing">click to open · Shift+click to focus</span>
      </aside>
    </Transition>

    <p v-if="graph?.truncated" class="p-graph__notice">Showing the first {{ graph.node_limit.toLocaleString() }} nodes; {{ graph.omitted_edges.toLocaleString() }} relations left out. Narrow the filters or focus on an asset.</p>

    <div v-if="graph && !graph.nodes.length && !loading" class="p-graph__empty">
      <h3>No relations to draw</h3>
      <p>Sync the inventory or widen the filters. Relations come from recorded research; nothing is discovered from here.</p>
    </div>

    <p v-if="loading" class="p-graph__loading">Laying out…</p>
  </section>
</template>

<style scoped src="../notes/note-graph.css"></style>

<style scoped>
.p-graph__snapshot {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 9px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--surface);
  font-size: var(--t-sm);
  color: var(--fg-muted);
  text-decoration: none;
}

.p-graph__snapshot:hover {
  color: var(--fg);
}
</style>

<style scoped>
.p-asset-graph {
  min-height: 520px;
}

.p-asset-graph__edges {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin: 4px 0;
  padding: 0;
  list-style: none;
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-asset-graph__edges strong {
  font-weight: 500;
  color: var(--fg);
}

.p-asset-graph__edges small {
  display: block;
  font-size: var(--t-xs);
  color: var(--fg-faint);
}

.p-graph__kind.is-static {
  cursor: default;
}
</style>
