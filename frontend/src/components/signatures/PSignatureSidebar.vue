<script setup lang="ts">
/**
 * The signature library: search, a filter folded into the field
 * (`PListFilter`), one line of actions (`PSignatureBulkBar`) and the
 * signatures under the heading of their group. Only the rows in view are
 * drawn and the next ones are read as the list nears its end.
 *
 * A click opens a signature. The box in front of a row, Ctrl/Cmd+click
 * and Shift+click select, Ctrl+A selects all that match and Escape
 * clears. The buttons on top import Nuclei templates, open the template
 * repositories and add a signature.
 */

import { useVirtualizer } from '@tanstack/vue-virtual'
import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PIconButton from '@/components/atoms/PIconButton.vue'
import PListFilter from '@/components/molecules/PListFilter.vue'
import PSecondaryNav from '@/components/organisms/PSecondaryNav.vue'
import type { SignatureBulkAction, SignatureTarget } from '@/api/types'
import { useSignatureList } from '@/composables/useSignatureList'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import { isKey } from '@/utils/keys'
import PNucleiImport from './PNucleiImport.vue'
import PSignatureBulkBar from './PSignatureBulkBar.vue'
import PSignatureGroupHead from './PSignatureGroupHead.vue'
import PSignatureNavRow from './PSignatureNavRow.vue'
import PTemplateRepositories from './PTemplateRepositories.vue'

const emit = defineEmits<{ select: [id: string] }>()

const ROW_HEIGHT = 32

const templates = useTemplatesStore()
const ui = useUiStore()

const { entries, count, target, deletable, clear, selectAll, pick, isSelected } = useSignatureList()

const scroller = ref<HTMLElement | null>(null)
const busy = ref<boolean>(false)
const repositories = ref<boolean>(false)
const importing = ref<boolean>(false)

const choices = computed(() => [
  { value: 'all',    label: 'All signatures', count: templates.counts.all },
  { value: 'active', label: 'Turned on',      count: templates.counts.active },
  { value: 'custom', label: 'Written by you', count: templates.counts.custom },
  ...(templates.counts.imported ? [{ value: 'imported', label: 'From Nuclei', count: templates.counts.imported }] : []),
])

const virtualizer = useVirtualizer(
  computed(() => ({
    count:            entries.value.length,
    getScrollElement: () => scroller.value,
    estimateSize:     () => ROW_HEIGHT,
    overscan:         10,
  })),
)

const rows = computed(() => virtualizer.value.getVirtualItems().flatMap((item) => {
  const entry = entries.value[item.index]

  return entry ? [{ ...entry, start: item.start, index: item.index }] : []
}))

watch(rows, (visible) => {
  const last = visible[visible.length - 1]

  if (last && last.index >= entries.value.length - 30) {
    void templates.more().catch(ui.fail)
  }
})

watch(() => [templates.query, templates.kind], () => { scroller.value?.scrollTo({ top: 0 }) })

const DONE: Record<SignatureBulkAction, string> = { on: 'Turned on', off: 'Turned off', delete: 'Deleted' }

async function act(on: SignatureTarget, action: SignatureBulkAction): Promise<void> {
  busy.value = true

  try {
    const changed = await templates.bulk(on, action)

    ui.notify(`${DONE[action]} ${changed.toLocaleString()} ${changed === 1 ? 'signature' : 'signatures'}`)
    clear()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = false
  }
}

function onKeydown(event: KeyboardEvent): void {
  if ((event.ctrlKey || event.metaKey) && isKey(event, 'a')) {
    event.preventDefault()
    selectAll()
  } else if (event.key === 'Escape') {
    clear()
  }
}
</script>

<template>
  <PSecondaryNav title="Signatures" fill>
    <template #action>
      <PIconButton tooltip="Import Nuclei templates" @click="importing = true">
        <PIcon name="upload" :size="14" />
      </PIconButton>
      <PIconButton tooltip="Template repositories" @click="repositories = true">
        <PIcon name="download" :size="14" />
      </PIconButton>
      <PIconButton tooltip="New signature" shortcut="N" @click="ui.open('signature')">
        <PIcon name="plus" :size="14" />
      </PIconButton>
    </template>

    <div class="p-sig-side">
      <PListFilter v-model:query="templates.query" v-model:filter="templates.kind" :choices="choices" placeholder="Name, id or tag…" />

      <PSignatureBulkBar v-if="templates.loaded" :total="templates.total" :count="count" :deletable="deletable" :busy="busy" @all="selectAll" @clear="clear" @act="(action) => act(target, action)" />

      <div v-if="!templates.loaded" class="p-sig-side__loading" role="status" aria-busy="true" aria-label="Loading">
        <span v-for="index in 6" :key="index" class="phantom-skeleton" aria-hidden="true" />
      </div>

      <p v-else-if="!templates.total" class="p-sig-side__empty">
        {{ templates.counts.all ? 'No signature matches.' : 'No signatures yet.' }}
      </p>

      <div ref="scroller" class="p-sig-side__scroll" @keydown="onKeydown">
        <div class="p-sig-side__space" :style="{ height: `${virtualizer.getTotalSize()}px` }">
          <div v-for="row in rows" :key="row.key" class="p-sig-side__row" :style="{ transform: `translateY(${row.start}px)`, height: `${ROW_HEIGHT}px` }">
            <PSignatureGroupHead v-if="row.group" :group="row.group" :busy="busy" @act="(action) => act({ match: { ...templates.match, group: row.group!.name } }, action)" />
            <PSignatureNavRow v-else :template="row.template" :active="row.template.id === templates.activeId" :selected="isSelected(row.template.pk)" :selecting="count > 0" @select="(id: string) => emit('select', id)" @pick="pick" />
          </div>
        </div>
      </div>
    </div>
  </PSecondaryNav>

  <PTemplateRepositories v-model:open="repositories" />
  <PNucleiImport v-model:open="importing" />
</template>

<style scoped>
.p-sig-side {
  display: flex;
  flex-direction: column;
  height: 100%;
}

.p-sig-side :deep(.p-list-filter) {
  padding-bottom: 6px;
}

.p-sig-side__loading {
  display: grid;
  gap: 6px;
  padding: 4px 8px;
}

.p-sig-side__loading span {
  height: 30px;
  border-radius: var(--r-2);
}

.p-sig-side__empty {
  margin: 0;
  padding: 12px 8px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-sig-side__scroll {
  flex: 1;
  min-height: 0;
  margin-right: -8px;
  padding-right: 8px;
  overflow: hidden auto;
}

.p-sig-side__space {
  position: relative;
}

.p-sig-side__row {
  position: absolute;
  inset: 0 0 auto;
}
</style>
