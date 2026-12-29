<script setup lang="ts">
/**
 * Requests of the history linked to a finding as its evidence: request
 * line (credentials masked), status, the note and who linked it, with
 * the SHA-256 kept at linking and a warning when the stored request no
 * longer matches it. A row unfolds to its request and response; the
 * first one is unfolded. The menu opens it in HTTP history, edits its
 * caption, copies its URL or unlinks it (the request stays). Every row has the
 * same actions on right click and Shift+F10. **Evidence bundle** downloads the
 * finding with these requests, their captions and attached files as a
 * ZIP, masked under the export policy. Requests are linked from the
 * history row menu (Link to finding…) or by agents.
 */

import { computed, ref, watch } from 'vue'
import { API_BASE } from '@/api/http'
import PIcon from '@/components/atoms/PIcon.vue'
import PFindingRequestPreview from './PFindingRequestPreview.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { findingsApi } from '@/api/resources'
import type { FindingRequestItem } from '@/api/types'
import { useOpenObject } from '@/composables/useOpenObject'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import type { Finding } from '@/types'
import { linkedRequestMenu, type LinkedRequestAction } from '@/utils/menus/finding'
import { onMenuKey } from '@/utils/menuKey'
import { maskUrl } from '@/utils/secrets'
import { fmtRel } from '@/utils/time'

interface Props {
  finding: Finding
}

const props = defineProps<Props>()
const emit = defineEmits<{ count: [number] }>()

const ui = useUiStore()
const workspace = useWorkspaceStore()
const openObject = useOpenObject()

const rows = ref<FindingRequestItem[]>([])
const previewing = ref<Set<number>>(new Set())
const captioning = ref<number | null>(null)
const caption = ref<string>('')

const bundleUrl = computed<string>(() => {
  const path = `${API_BASE}/findings/${props.finding.id}/bundle`

  return `${path}?reveal=false`
})

function togglePreview(flowId: number): void {
  const next = new Set(previewing.value)

  if (!next.delete(flowId)) next.add(flowId)

  previewing.value = next
}

function kept(row: FindingRequestItem): string | undefined {
  if (!row.sha256) {
    return undefined
  }

  return row.app_version ? t('findings.linked.keptBy', { hash: row.sha256, version: row.app_version }) : t('findings.linked.kept', { hash: row.sha256 })
}

async function saveCaption(row: FindingRequestItem): Promise<void> {
  if (!workspace.ready) return

  try {
    rows.value = await findingsApi.linkRequest(props.finding.id, row.flow_id, caption.value.trim() || null)
    captioning.value = null
  } catch (failure) {
    ui.fail(failure)
  }
}

watch(() => [props.finding.id, props.finding.updated_at?.getTime()], async () => {
  rows.value = !workspace.ready ? [] : await findingsApi.requests(props.finding.id).catch(() => [])
  emit('count', rows.value.length)
}, { immediate: true })

watch(() => rows.value[0]?.flow_id, (first) => {
  previewing.value = new Set(first === undefined ? [] : [first])
}, { immediate: true })

async function run(action: LinkedRequestAction, row: FindingRequestItem): Promise<void> {
  if (action === 'open') {
    openObject('flow', row.flow_id)
  } else if (action === 'preview') {
    togglePreview(row.flow_id)
  } else if (action === 'caption') {
    caption.value = row.note ?? ''
    captioning.value = row.flow_id
  } else if (action === 'copy') {
    try {
      await navigator.clipboard.writeText(maskUrl(row.url))
      ui.notify(t('findings.linked.urlCopied'))
    } catch (failure) {
      ui.fail(failure)
    }
  } else if (workspace.ready) {
    try {
      rows.value = await findingsApi.unlinkRequest(props.finding.id, row.flow_id)
      ui.notify(t('findings.linked.unlinked'))
    } catch (failure) {
      ui.fail(failure)
    }
  }
}
</script>

<template>
  <section v-if="rows.length" class="p-finding-requests" :aria-label="t('findings.linked.title')">
    <header class="p-finding-requests__head">
      <h3>{{ t('findings.linked.title') }} <span>{{ rows.length }}</span></h3>
      <a class="p-finding-requests__bundle" :href="bundleUrl" download :title="t('findings.linked.bundleHint')">{{ t('findings.linked.bundle') }}</a>
    </header>

    <ul>
      <li v-for="row in rows" :key="row.flow_id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <button type="button" :aria-expanded="previewing.has(row.flow_id)" class="p-finding-requests__row" @click="run('preview', row)" @keydown="onMenuKey">
              <PIcon name="chevron-right" :size="12" class="p-finding-requests__fold" />
              <span class="p-finding-requests__method">{{ row.method }}</span>
              <span class="p-finding-requests__main">
                <span class="p-finding-requests__url">{{ maskUrl(row.url) }}</span>
                <span v-if="row.note" class="p-finding-requests__note">{{ row.note }}</span>
                <span v-if="row.intact === false" class="p-finding-requests__changed" role="note">{{ t('findings.linked.changed') }}</span>
              </span>
              <span class="p-finding-requests__meta">
                <b>{{ row.status_code ?? '—' }}</b>
                <small :title="kept(row)">{{ t(row.actor === 'agent' ? 'findings.linked.agent' : 'findings.linked.you') }} · {{ row.linked_at ? fmtRel(new Date(row.linked_at)) : '' }}</small>
              </span>
            </button>
          </ContextMenuTrigger>

          <PObjectMenu :items="linkedRequestMenu()" :label="`${row.method} ${row.url}`" @pick="(action: LinkedRequestAction) => run(action, row)" />
        </ContextMenu>

        <form v-if="captioning === row.flow_id" class="p-finding-requests__caption" @submit.prevent="saveCaption(row)" @keydown.esc="captioning = null">
          <input v-model="caption" maxlength="200" :placeholder="t('findings.linked.captionHint')" :aria-label="t('findings.linked.caption')" autofocus />
          <button type="submit">{{ t('common.actions.save') }}</button>
          <button type="button" @click="captioning = null">{{ t('common.actions.cancel') }}</button>
        </form>

        <PFindingRequestPreview v-if="previewing.has(row.flow_id)" :flow-id="row.flow_id" />
      </li>
    </ul>
  </section>
</template>

<style scoped>
.p-finding-requests__head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
}

.p-finding-requests__bundle {
  font-size: var(--t-sm);
  color: var(--fg-muted);
  text-decoration: none;
}

.p-finding-requests__bundle:hover {
  color: var(--fg);
  text-decoration: underline;
}

.p-finding-requests__caption {
  display: flex;
  gap: 6px;
  margin: 2px 0 6px 54px;
}

.p-finding-requests__caption input {
  flex: 1;
  height: 28px;
  padding: 0 8px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font: inherit;
  font-size: var(--t-base);
  color: var(--fg);
  outline: none;
}

.p-finding-requests__caption button {
  height: 28px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  background: var(--hover);
  font: inherit;
  font-size: var(--t-sm);
  color: var(--fg);
  cursor: pointer;
}

.p-finding-requests h3 span {
  margin-left: 6px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-finding-requests ul {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-finding-requests__row {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  width: 100%;
  padding: 8px;
  border: 0;
  border-radius: var(--r-2);
  background: transparent;
  font: inherit;
  text-align: left;
  color: var(--fg);
  cursor: pointer;
}

.p-finding-requests__row:hover,
.p-finding-requests__row:focus-visible,
.p-finding-requests__row[data-state='open'] {
  background: var(--hover);
}

.p-finding-requests__fold {
  margin-top: 3px;
  color: var(--fg-faint);
  transition: transform var(--dur-fast) var(--ease);
}

[aria-expanded='true'] > .p-finding-requests__fold {
  transform: rotate(90deg);
}

.p-finding-requests__method {
  flex-shrink: 0;
  min-width: 44px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
}

.p-finding-requests__main {
  flex: 1;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.p-finding-requests__url {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-finding-requests__note {
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-finding-requests__changed {
  font-size: var(--t-sm);
  color: var(--err);
}

.p-finding-requests__meta {
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 2px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-finding-requests__meta b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}
</style>
