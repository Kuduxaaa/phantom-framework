<script setup lang="ts">
/**
 * One asset in detail, only what there is to say: its value, scope and how
 * often it was seen; Accept or Ignore while it is new; bookmark, tags and
 * note; the attributes its name does not already carry; what it is
 * related to; and the records it was seen in, which open (the request in
 * Proxy history, the scan, finding or target). Ownership and the user's
 * own fields appear once set, or from the ⋯ menu. Discovery never grants
 * testing permission: scope is shown, not changed, here. Drag its left
 * edge to resize it.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PResizeHandle from '@/components/atoms/PResizeHandle.vue'
import { useObjectMenu } from '@/composables/useObjectMenu'
import { useResizable } from '@/composables/useResizable'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectAnnotations from '@/components/annotations/PObjectAnnotations.vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import PAssetFields from './PAssetFields.vue'
import PAssetOwnership from './PAssetOwnership.vue'
import type { AssetDetail, AssetObservation, AssetOwnership, AssetReview } from '@/api/assetTypes'
import { useRouter } from 'vue-router'
import { useFindingsStore } from '@/stores/findings'
import { useScansStore } from '@/stores/scans'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import { fmtRel } from '@/utils/time'

interface Props {
  asset: AssetDetail
}

const props = defineProps<Props>()

const panel = useResizable('asset-inspector', { initial: 400, min: 320, max: 860 })

const emit = defineEmits<{
  review: [value: AssetReview]
  fields: [value: Record<string, string>]
  ownership: [value: AssetOwnership]
  close:  []
}>()

const router = useRouter()
const scans = useScansStore()
const findings = useFindingsStore()
const targets = useTargetsStore()
const ui = useUiStore()
const menu = useObjectMenu()

const SOURCES: Record<string, string> = {
  proxy_flow: 'Request',
  scan:       'Scan',
  finding:    'Finding',
  target:     'Target',
}

const OPENABLE = ['proxy_flow', 'scan', 'finding', 'target']

/**
 * Whether an observation's source record can be opened: a flow, scan,
 * finding or target that still exists.
 */
function openable(item: AssetObservation): boolean {
  return item.source_id !== null && item.exists !== false && OPENABLE.includes(item.source_kind)
}

/**
 * Open the record that observed the asset: the exact request in Proxy
 * history, or the scan, finding or target.
 */
function openSource(item: AssetObservation): void {
  const id = item.source_id as number

  if (item.source_kind === 'proxy_flow') {
    void router.push({ path: '/proxy', query: { tool: 'history', flow: String(id) } })
  } else if (item.source_kind === 'scan') {
    scans.open(id).catch(ui.fail)
    void router.push('/scans')
  } else if (item.source_kind === 'finding') {
    findings.inspect(id)
    void router.push('/findings')
  } else {
    targets.setActive(id)
    void router.push('/targets')
  }
}

/**
 * One line per observation: how it was seen, without raw JSON.
 */
function detailText(details: Record<string, unknown>): string {
  return Object.values(details).filter((value) => typeof value !== 'object' && value !== '').slice(0, 3).join(' · ')
}

const words = (name: string): string => name.replace(/_/g, ' ')

const editingFields = ref<boolean>(false)
const editingOwner = ref<boolean>(false)

watch(() => props.asset.id, () => {
  editingFields.value = false
  editingOwner.value = false
})

/**
 * Scope, the review decision and how sure Phantom is, when it is not.
 */
const standing = computed<string>(() => [
  { in: 'In scope', out: 'Out of scope', unknown: 'Scope unknown' }[props.asset.scope],
  props.asset.review === 'accepted' ? 'Accepted' : props.asset.review === 'ignored' ? 'Ignored' : '',
  props.asset.confidence < 0.8 ? `${Math.round(props.asset.confidence * 100)}% sure` : '',
].filter(Boolean).join(' · '))

const seen = computed<string>(() => {
  const { observation_count: count, first_seen_at: first, last_seen_at: last } = props.asset

  return count > 1 ? `Seen ${count.toLocaleString()} times, first ${fmtRel(new Date(first))}, last ${fmtRel(new Date(last))}` : `Seen once, ${fmtRel(new Date(last))}`
})

/**
 * The attributes the asset's own name does not already say.
 */
const details = computed<{ name: string; value: string }[]>(() => Object.entries(props.asset.attributes)
  .map(([name, value]) => ({
    name:  words(name),
    value: Array.isArray(value) ? value.map((item) => (typeof item === 'object' ? JSON.stringify(item) : String(item))).join(', ') : value !== null && typeof value === 'object' ? JSON.stringify(value) : String(value ?? ''),
  }))
  .filter((item) => item.value !== '' && item.value !== '{}' && !props.asset.value.includes(item.value))
  .filter((item) => !(item.name === 'port' && ['80', '443'].includes(item.value))))
</script>

<template>
  <aside
    class="p-asset-panel"
    :class="{ 'is-dragging': panel.dragging.value }"
    :style="{ width: `${panel.width.value}px` }"
    :aria-label="`Asset ${asset.value}`"
    @keydown.esc="emit('close')"
  >
    <PResizeHandle :panel="panel" edge="start" label="Resize asset inspector" />
    <div class="p-asset-inspector">
      <header>
        <small>{{ words(asset.type) }}</small>
        <PMoreMenu label="Asset actions">
          <DropdownMenuItem @select="menu.copy(asset.value, 'Copied')"><PIcon name="copy" :size="14" />Copy</DropdownMenuItem>
          <DropdownMenuItem v-if="asset.review !== 'discovered'" @select="emit('review', 'discovered')"><PIcon name="undo" :size="14" />Undo {{ asset.review === 'accepted' ? 'accept' : 'ignore' }}</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem @select="editingOwner = true"><PIcon name="shield" :size="14" />Record who owns it…</DropdownMenuItem>
          <DropdownMenuItem @select="editingFields = true"><PIcon name="plus" :size="14" />Add your own field…</DropdownMenuItem>
        </PMoreMenu>
        <button type="button" class="p-asset-inspector__close" aria-label="Close" @click="emit('close')"><PIcon name="close" :size="14" /></button>
      </header>

      <div class="p-asset-inspector__what">
        <h2>{{ asset.value }}</h2>
        <p :class="`is-${asset.scope}`">{{ standing }}</p>
        <p>{{ seen }}</p>
      </div>

      <div v-if="asset.review === 'discovered'" class="p-asset-inspector__review" role="group" aria-label="Review">
        <PButton variant="secondary" @click="emit('review', 'accepted')">Accept</PButton>
        <PButton variant="ghost" @click="emit('review', 'ignored')">Ignore</PButton>
      </div>

      <PObjectAnnotations :key="asset.id" kind="asset" :object-id="asset.id" />

      <section v-if="details.length">
        <h3>Details</h3>
        <dl class="p-asset-inspector__attrs">
          <div v-for="item in details" :key="item.name"><dt>{{ item.name }}</dt><dd>{{ item.value }}</dd></div>
        </dl>
      </section>

      <PAssetFields v-if="editingFields || Object.keys(asset.custom_fields).length" :fields="asset.custom_fields" @save="(value) => { emit('fields', value); editingFields = false }" />

      <PAssetOwnership
        v-if="editingOwner || (asset.ownership ?? 'unverified') !== 'unverified'"
        :ownership="{ ownership: asset.ownership ?? 'unverified', ownership_method: asset.ownership_method ?? null, ownership_note: asset.ownership_note ?? null, ownership_at: asset.ownership_at ?? null }"
        @save="(value) => { emit('ownership', value); editingOwner = false }"
      />

      <section v-if="asset.relations.length">
        <h3>Related</h3>
        <ul class="p-asset-inspector__list">
          <li v-for="relation in asset.relations" :key="relation.id">
            <span :class="{ 'is-missing': relation.peer.missing }">{{ relation.peer.label }}</span>
            <small>{{ relation.direction === 'in' ? `${words(relation.relation)} this` : words(relation.relation) }}</small>
          </li>
        </ul>
      </section>

      <section v-if="asset.observations.length">
        <h3>Seen in</h3>
        <ul class="p-asset-inspector__list">
          <li v-for="item in asset.observations" :key="item.id">
            <button v-if="openable(item)" type="button" :title="detailText(item.details) || undefined" @click="openSource(item)">{{ SOURCES[item.source_kind] ?? words(item.source_kind) }} {{ item.source_id }}</button>
            <span v-else :class="{ 'is-missing': item.exists === false }">{{ SOURCES[item.source_kind] ?? words(item.source_kind) }} {{ item.source_ref }}</span>
            <small>{{ fmtRel(new Date(item.observed_at)) }}</small>
          </li>
        </ul>
      </section>

      <details v-if="asset.history.length > 1" class="p-asset-inspector__past">
        <summary>History</summary>
        <ul class="p-asset-inspector__list">
          <li v-for="event in asset.history" :key="event.id">
            <span>{{ words(event.kind) }}</span>
            <small>{{ event.actor }}{{ event.created_at ? `, ${fmtRel(new Date(event.created_at))}` : '' }}</small>
          </li>
        </ul>
      </details>
    </div>
  </aside>
</template>

<style scoped src="./asset-inspector.css"></style>
