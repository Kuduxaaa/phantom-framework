<script setup lang="ts">
/**
 * Proxy page.
 *
 * The sidebar switches between the proxy tools (History, Intercept,
 * Repeater, Intruder, Comparer, Timeline, Settings), the scope view and the hosts seen in
 * history. The sheet has one compact header with two independent
 * switches, capture and intercept, then the active tool. The repeater stays mounted (hidden with `v-show`) so its tabs
 * survive switching tools; requests reach it through its `open` method.
 *
 * Links can open a tool (`?tool=`), filter History (`?host=`, `?tag=`)
 * and select one request (`?flow=`), also while the page is open (an
 * agent's `ui_open` and `ui_navigate` change them without a reload).
 */

import { computed, onMounted, ref, watch } from 'vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PProxyHeader from '@/components/proxy/PProxyHeader.vue'
import PProxySidebar from '@/components/proxy/PProxySidebar.vue'
import PProxyComparerPane from '@/components/proxy/comparer/PProxyComparerPane.vue'
import PProxyDecoderPane from '@/components/proxy/decoder/PProxyDecoderPane.vue'
import PProxySequencerPane from '@/components/proxy/sequencer/PProxySequencerPane.vue'
import PProxyOobPane from '@/components/proxy/oob/PProxyOobPane.vue'
import PProxyCollectionsPane from '@/components/proxy/collections/PProxyCollectionsPane.vue'
import PProxyHistoryPane from '@/components/proxy/history/PProxyHistoryPane.vue'
import PProxyInterceptPane from '@/components/proxy/intercept/PProxyInterceptPane.vue'
import PProxyIntruderPane from '@/components/proxy/intruder/PProxyIntruderPane.vue'
import PProxyAccessPane from '@/components/proxy/access/PProxyAccessPane.vue'
import PProxyRepeaterPane from '@/components/proxy/repeater/PProxyRepeaterPane.vue'
import PProxyTimelinePane from '@/components/proxy/timeline/PProxyTimelinePane.vue'
import { openHistoryFrom } from '@/composables/useHistoryFilters'
import { useProxyContext } from '@/composables/useProxyContext'
import { useProxyTools, type ProxyScope, type ProxyTool } from '@/composables/useProxyTools'
import { useAnnotationsStore } from '@/stores/annotations'
import { useDecoderStore } from '@/stores/decoder'
import { useInterceptStore } from '@/stores/intercept'
import { useIntruderStore } from '@/stores/intruder'
import { useAccessStore } from '@/stores/access'
import { useProxyStore } from '@/stores/proxy'
import { useRoute, useRouter } from 'vue-router'
import { useWorkspaceStore } from '@/stores/workspace'
import { viewIdOf } from '@/utils/historyQuery'
import { tagIdsFromQuery } from '@/utils/annotationObjects'
import { idParam } from '@/utils/tagPage'
import type { HistoryViewQuery } from '@/api/annotationTypes'
import type { FlowDetail } from '@/api/types'

const proxy = useProxyStore()
const intercept = useInterceptStore()
const intruder = useIntruderStore()
const access = useAccessStore()
const decoder = useDecoderStore()
const annotations = useAnnotationsStore()
const workspace = useWorkspaceStore()

const TOOLS: ProxyTool[] = ['history', 'intercept', 'repeater', 'intruder', 'access', 'comparer', 'decoder', 'sequencer', 'oob', 'collections', 'timeline']

const route = useRoute()
const router = useRouter()

const requested = String(route.query.tool ?? '') as ProxyTool
const tool = ref<ProxyTool>(TOOLS.includes(requested) ? requested : 'history')

if (route.query.tool === 'settings') {
  void router.replace({ path: '/settings', query: { section: 'proxy' } })
}

useProxyContext(() => tool.value)
const scope = ref<ProxyScope>('all')
const hostFilter = ref<string | null>(typeof route.query.host === 'string' ? route.query.host : null)
openHistoryFrom({
  host:   hostFilter.value,
  tags:   tagIdsFromQuery(route.query.tag),
  search: typeof route.query.search === 'string' ? route.query.search : null,
})

const repeater = ref<InstanceType<typeof PProxyRepeaterPane> | null>(null)

const viewQuery = computed<HistoryViewQuery | null>(() => {
  const id = viewIdOf(scope.value)

  return id === null ? null : annotations.views.find((view) => view.id === id)?.query ?? null
})

watch(() => workspace.ready, () => {
  if (viewIdOf(scope.value) !== null || scope.value === 'bookmarked') {
    scope.value = 'all'
  }
})

const { tools } = useProxyTools(() => repeater.value?.count ?? 0)

const title = computed<string>(() => tools.value.find((item) => item.id === tool.value)?.label ?? 'Proxy')

onMounted(() => {
  void intercept.load()

  const flow = idParam(route.query.flow)

  if (flow !== null) {
    proxy.select(flow).catch(() => undefined)
  }
})

/**
 * Load the selected flow into the repeater, optionally sending it at once.
 */
function repeat(send: boolean): void {
  if (proxy.detail) {
    openInRepeater(proxy.detail, send)
  }
}

function openInRepeater(flow: FlowDetail, send = false): void {
  if (repeater.value) {
    repeater.value.open(flow, send)
    tool.value = 'repeater'
  }
}

/**
 * The proxy's settings moved to Settings; their earlier address follows.
 */
watch(() => route.query.tool, (value) => {
  if (value === 'settings') {
    void router.replace({ path: '/settings', query: { section: 'proxy' } })

    return
  }

  const next = String(value ?? '') as ProxyTool

  if (TOOLS.includes(next)) {
    tool.value = next
  }
})

/**
 * The open tool stays in the address, so a reload or a bookmark opens it.
 */
watch(tool, (value) => {
  if (route.path.startsWith('/proxy') && String(route.query.tool ?? 'history') !== value) {
    void router.replace({ query: { ...route.query, tool: value === 'history' ? undefined : value } })
  }
})

watch(() => route.query.flow, (value) => {
  const flow = idParam(value)

  if (flow !== null && proxy.selectedId !== flow) {
    proxy.select(flow).catch(() => undefined)
  }
})

watch(() => intruder.focusTick, () => (tool.value = 'intruder'))
watch(() => access.focusTick, () => (tool.value = 'access'))
watch(() => decoder.focusTick, () => (tool.value = 'decoder'))
watch(() => decoder.repeaterTick, () => {
  if (repeater.value) {
    repeater.value.openRaw(decoder.repeaterRaw)
    tool.value = 'repeater'
  }
})
</script>

<template>
  <PProxySidebar v-model:tool="tool" v-model:scope="scope" v-model:host="hostFilter" :tools="tools" />

  <PMainPanel>
    <PProxyHeader :title="title" :tool="tool" @cleared="hostFilter = null" />

    <PProxyHistoryPane
      v-if="tool === 'history'"
      v-model:host="hostFilter"
      v-model:scope="scope"
      :view-query="viewQuery"
      @repeat="repeat"
      @compared="(full: boolean) => full && (tool = 'comparer')"
    />

    <PProxyInterceptPane v-else-if="tool === 'intercept'" />

    <PProxyIntruderPane v-else-if="tool === 'intruder'" @repeat="openInRepeater" @compared="tool = 'comparer'" />

    <PProxyAccessPane v-else-if="tool === 'access'" @compared="tool = 'comparer'" />

    <PProxyComparerPane v-else-if="tool === 'comparer'" />

    <PProxyDecoderPane v-else-if="tool === 'decoder'" />

    <PProxySequencerPane v-else-if="tool === 'sequencer'" />

    <PProxyOobPane v-else-if="tool === 'oob'" />

    <PProxyCollectionsPane v-else-if="tool === 'collections'" @opened="tool = 'repeater'" />

    <PProxyTimelinePane v-else-if="tool === 'timeline'" />

    <PProxyRepeaterPane v-show="tool === 'repeater'" ref="repeater" :visible="tool === 'repeater'" @compared="tool = 'comparer'" />
  </PMainPanel>
</template>
