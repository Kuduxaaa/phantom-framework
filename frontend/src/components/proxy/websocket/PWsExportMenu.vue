<script setup lang="ts">
/**
 * Export a session's messages as JSON lines, with the list filters,
 * under the export redaction policy: "Secrets masked" always, "As
 * captured" only when the policy allows it. The export is probed first
 * (status and headers, body cancelled) so a refusal shows as a toast.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { probe } from '@/api/http'
import { useRedactionStore } from '@/stores/redaction'
import { useUiStore } from '@/stores/ui'
import { useVaultsStore } from '@/stores/vaults'
import { framesExportUrl, type FrameFilters } from '@/utils/websocket'

interface Props {
  flowId:  number
  filters: FrameFilters
}

const props = defineProps<Props>()

const redaction = useRedactionStore()
const vaults = useVaultsStore()
const ui = useUiStore()
const router = useRouter()

const exporting = ref<boolean>(false)

const canReveal = computed<boolean>(() => (redaction.policy?.export.mode ?? 'redact') !== 'redact')

async function run(reveal: boolean): Promise<void> {
  const vaultId = vaults.activeId

  if (vaultId === null || exporting.value) {
    return
  }

  const url = framesExportUrl(vaultId, props.flowId, props.filters, reveal)

  exporting.value = true

  try {
    const headers = await probe(url)
    const masked = headers.get('x-phantom-redacted') === 'true'
    const link = document.createElement('a')

    link.href = url
    link.download = ''
    link.rel = 'noopener'
    link.click()

    ui.notify(`Exporting messages as JSON lines${masked ? ', secrets masked' : ''}`)
  } catch (error) {
    ui.fail(error)
  } finally {
    exporting.value = false
  }
}
</script>

<template>
  <DropdownMenu @update:open="(value: boolean) => value && redaction.ensure()">
    <DropdownMenuTrigger as-child>
      <button type="button" class="p-wsexport" :disabled="exporting" title="Export messages">
        <PIcon name="download" :size="13" />
        Export
      </button>
    </DropdownMenuTrigger>

    <DropdownMenuContent align="end" :side-offset="6" class="w-64">
      <DropdownMenuLabel class="p-wsexport__label">Messages as JSON lines · current filters</DropdownMenuLabel>

      <DropdownMenuItem @select="run(false)">
        <PIcon name="lock" :size="14" />
        Secrets masked
      </DropdownMenuItem>

      <DropdownMenuItem v-if="canReveal" @select="run(true)">
        <PIcon name="eye" :size="14" />
        As captured
      </DropdownMenuItem>

      <DropdownMenuItem v-else class="p-wsexport__hint" @select="router.push('/settings?section=privacy')">
        Exports always mask secrets. Change in Settings
      </DropdownMenuItem>
    </DropdownMenuContent>
  </DropdownMenu>
</template>

<style scoped>
.p-wsexport {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-wsexport:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-wsexport__label {
  font-size: 11px;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-wsexport__hint {
  font-size: 12px;
  line-height: 1.45;
  white-space: normal;
  color: var(--fg-faint);
}
</style>
