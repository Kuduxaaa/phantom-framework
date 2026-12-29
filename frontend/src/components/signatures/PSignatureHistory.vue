<script setup lang="ts">
/**
 * Earlier templates of a signature, newest first: the version, where it
 * came from (your edit or a built-in update), who replaced it, when, and
 * its SHA-256. Pick one to read its YAML; a user signature can restore it
 * (the current template is kept first). Every row has the same actions on
 * right click.
 */

import { ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PCodeBlock from '@/components/atoms/PCodeBlock.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { signaturesApi } from '@/api/resources'
import type { SignatureRevision } from '@/api/types'
import { useUiStore } from '@/stores/ui'
import { signatureRevisionMenu, type SignatureRevisionAction } from '@/utils/menus/signature'
import { onMenuKey } from '@/utils/menuKey'
import { fmtRel } from '@/utils/time'

interface Props {
  signatureId: number
  isUser:      boolean
  version:     number
}

const props = defineProps<Props>()

const emit = defineEmits<{ restored: [] }>()

const ui = useUiStore()

const rows = ref<SignatureRevision[]>([])
const chosen = ref<SignatureRevision | null>(null)
const busy = ref<boolean>(false)

watch(() => [props.signatureId, props.version], async () => {
  chosen.value = null
  rows.value = await signaturesApi.revisions(props.signatureId).catch(() => [])
}, { immediate: true })

async function run(action: SignatureRevisionAction, row: SignatureRevision): Promise<void> {
  if (action === 'view') {
    chosen.value = row
  } else if (action === 'copy') {
    await navigator.clipboard.writeText(row.checksum).then(() => ui.notify('SHA-256 copied')).catch(ui.fail)
  } else {
    busy.value = true

    try {
      await signaturesApi.restoreRevision(props.signatureId, row.id)
      ui.notify(`Version ${row.version ?? ''} restored; the template it replaced is kept`)
      emit('restored')
    } catch (failure) {
      ui.fail(failure)
    } finally {
      busy.value = false
    }
  }
}
</script>

<template>
  <div class="p-sig-history">
    <p v-if="!rows.length" class="p-sig-history__empty">No earlier versions. A version is kept each time the template changes, by your edit or a built-in update.</p>

    <ul v-else class="p-sig-history__list" aria-label="Earlier versions">
      <li v-for="row in rows" :key="row.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <button type="button" class="p-sig-history__row" :class="{ 'is-chosen': chosen?.id === row.id }" @click="chosen = row" @keydown="onMenuKey">
              <strong>v{{ row.version ?? '?' }}</strong>
              <span>{{ row.source === 'builtin' ? 'Built-in update' : row.actor === 'agent' ? 'Agent edit' : 'Your edit' }}</span>
              <code :title="row.checksum">{{ row.checksum.slice(0, 12) }}</code>
              <small>{{ row.created_at ? fmtRel(new Date(row.created_at)) : '' }}</small>
            </button>
          </ContextMenuTrigger>
          <PObjectMenu :items="signatureRevisionMenu(isUser)" :label="`v${row.version ?? '?'}`" @pick="(action: SignatureRevisionAction) => run(action, row)" />
        </ContextMenu>
      </li>
    </ul>

    <section v-if="chosen" class="p-sig-history__read">
      <header>
        <span>v{{ chosen.version ?? '?' }} · replaced {{ chosen.created_at ? new Date(chosen.created_at).toLocaleString() : '' }}</span>
        <PButton v-if="isUser" variant="secondary" size="sm" :disabled="busy" @click="run('restore', chosen)">Restore this version</PButton>
      </header>
      <PCodeBlock multiline>{{ chosen.template }}</PCodeBlock>
    </section>
  </div>
</template>

<style scoped>
.p-sig-history {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.p-sig-history__empty {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-sig-history__list {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-sig-history__row {
  display: flex;
  align-items: center;
  gap: 14px;
  width: 100%;
  padding: 9px 10px;
  border: 0;
  border-bottom: 1px solid var(--line);
  background: transparent;
  font: inherit;
  font-size: var(--t-base);
  text-align: left;
  color: var(--fg);
  cursor: pointer;
}

.p-sig-history__row:hover,
.p-sig-history__row:focus-visible,
.p-sig-history__row.is-chosen,
.p-sig-history__row[data-state='open'] {
  background: var(--hover);
}

.p-sig-history__row strong {
  width: 56px;
  font-family: var(--font-mono);
  font-weight: 500;
}

.p-sig-history__row span {
  flex: 1;
  color: var(--fg-muted);
}

.p-sig-history__row code {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-sig-history__row small {
  width: 90px;
  text-align: right;
  color: var(--fg-faint);
}

.p-sig-history__read header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 8px;
  font-size: var(--t-base);
  color: var(--fg-muted);
}
</style>
