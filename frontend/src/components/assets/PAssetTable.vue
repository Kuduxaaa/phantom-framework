<script setup lang="ts">
/**
 * The asset inventory as rows: value with its host (and, when it matters,
 * that it is out of scope or reviewed), type, sources, findings and when
 * it was last seen. A click opens the
 * inspector; Ctrl/Cmd+click and Shift+click select rows for a bulk
 * review. Each row has a right-click menu (also Shift+F10) to open,
 * review, show its traffic, copy or delete it (confirmed in the row).
 */

import { ref } from 'vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { AssetSummary } from '@/api/assetTypes'
import { useTargetsStore } from '@/stores/targets'
import { onMenuKey } from '@/utils/menuKey'
import { assetMenu, type AssetAction } from '@/utils/menus/asset'
import { shortAge } from '@/utils/shortAge'

interface Props {
  assets:   AssetSummary[]
  openId:   number | null
  selected: Set<number>
  typed?:   boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{
  open:   [asset: AssetSummary]
  pick:   [asset: AssetSummary, order: number[], shift: boolean]
  action: [asset: AssetSummary, action: AssetAction]
}>()

const targets = useTargetsStore()

const confirming = ref<number | null>(null)

function click(asset: AssetSummary, event: MouseEvent): void {
  if (event.ctrlKey || event.metaKey || event.shiftKey) {
    emit('pick', asset, props.assets.map((item) => item.id), event.shiftKey)

    return
  }

  emit('open', asset)
}

function run(asset: AssetSummary, action: AssetAction): void {
  if (action === 'delete') {
    confirming.value = asset.id

    return
  }

  emit('action', asset, action)
}

const TYPE_NAME: Record<string, string> = { ip: 'IP address', api: 'API', websocket: 'WebSocket' }

const ORIGIN = /^((?:[A-Z]+ )?)[a-z][a-z0-9+.-]*:\/\/([^/?#\s]+)(.+)$/

/**
 * The part that tells assets apart: the method and path of a URL (its
 * host goes on the second line), anything else as it is.
 */
function shortValue(asset: AssetSummary): string {
  const match = ORIGIN.exec(asset.value)

  return match ? `${match[1]}${match[3]}` : asset.value
}

function hostOf(asset: AssetSummary): string {
  return ORIGIN.exec(asset.value)?.[2] ?? asset.host ?? ''
}

function sources(asset: AssetSummary): string {
  return Object.keys(asset.sources).map((name) => (name === 'proxy_flow' ? 'proxy' : name.replace('_', ' '))).join(', ') || asset.origin
}
</script>

<template>
  <div class="p-asset-table" :class="{ 'is-typed': typed }" role="grid" aria-label="Assets">
    <div class="p-asset-table__head" role="row">
      <span role="columnheader">Asset</span>
      <span v-if="typed" role="columnheader">Type</span>
      <span role="columnheader">Seen by</span>
      <span role="columnheader" class="is-end">Findings</span>
      <span role="columnheader" class="is-end">Last seen</span>
    </div>

    <div v-for="asset in assets" :key="asset.id" role="presentation">
      <PRowConfirm v-if="confirming === asset.id" :message="`Delete ${asset.value} with its evidence and history?`" :height="46" @keep="confirming = null" @confirm="confirming = null; emit('action', asset, 'delete')" />
      <ContextMenu v-else :modal="false">
        <ContextMenuTrigger as-child>
          <button
            type="button"
            role="row"
            class="p-asset-table__row"
            :class="{ 'is-open': asset.id === openId, 'is-picked': selected.has(asset.id), 'is-inactive': !asset.active }"
            :aria-selected="selected.size ? selected.has(asset.id) : undefined"
            @click="click(asset, $event)"
            @keydown="onMenuKey"
            @keydown.delete.prevent="confirming = asset.id"
          >
            <span role="gridcell" class="p-asset-table__value">
              <strong :title="asset.value">{{ shortValue(asset) }}</strong>
              <small>
                <template v-if="shortValue(asset) !== asset.value || (asset.host && asset.host !== asset.value)">{{ hostOf(asset) }}</template>
                <em v-if="asset.scope === 'out'">Out of scope</em>
                <em v-if="asset.review !== 'discovered'">{{ asset.review === 'accepted' ? 'Accepted' : 'Ignored' }}</em>
              </small>
            </span>
            <span v-if="typed" role="gridcell" class="p-asset-table__type">{{ TYPE_NAME[asset.type] ?? asset.type.replace('_', ' ') }}</span>
            <span role="gridcell" class="p-asset-table__faint">{{ sources(asset) }}</span>
            <span role="gridcell" class="p-asset-table__num">{{ asset.finding_count || '' }}</span>
            <span role="gridcell" class="p-asset-table__num p-asset-table__faint">{{ shortAge(new Date(asset.last_seen_at)) }}</span>
          </button>
        </ContextMenuTrigger>
        <PObjectMenu :items="assetMenu(asset, targets.named(asset.value) !== undefined)" :label="asset.value" mono @pick="(action) => run(asset, action)" />
      </ContextMenu>
    </div>
  </div>
</template>

<style scoped src="./asset-table.css"></style>
