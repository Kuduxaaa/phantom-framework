<script setup lang="ts">
/**
 * Right-click menu for selected text, shared by every text and message
 * view. With nothing selected the browser's own menu stays.
 *
 * Every selection can be copied. A URL, host, wildcard domain or IP gets
 * scope actions for the active workspace, applied by the backend. Any
 * selection can be sent to the offline Decoder, or quoted to the agent
 * (attached to the open conversation and shared as the selected text of
 * the workspace context, with its `source`, exactly as shown). Further
 * actions (payload collections) plug in through the `actions` slot,
 * which receives the classified selection.
 */

import { ref } from 'vue'
import { Translation as I18nT } from 'vue-i18n'
import type { BridgeRef } from '@/api/bridgeTypes'
import { useAttachToAgent } from '@/composables/useAttachToAgent'
import { t } from '@/i18n'
import PIcon from '../atoms/PIcon.vue'
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from '@/components/ui/context-menu'
import { useRoute, useRouter } from 'vue-router'
import { useFlowActions } from '@/composables/useFlowActions'
import { useDecoderStore } from '@/stores/decoder'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { hasMaskedSecret } from '@/utils/payloads'
import { classifySelection, selectedText, type SelectionInfo } from '@/utils/selection'

interface Props {
  source?: BridgeRef | null
}

const props = withDefaults(defineProps<Props>(), {
  source: null,
})

const root = ref<HTMLElement | null>(null)
const agent = useAttachToAgent()
const selection = ref<SelectionInfo | null>(null)

const actions = useFlowActions()
const ui = useUiStore()
const workspace = useWorkspaceStore()
const decoder = useDecoderStore()
const route = useRoute()
const router = useRouter()

function preview(text: string): string {
  const line = text.replace(/\s+/g, ' ').trim()

  return line.length > 42 ? `${line.slice(0, 42)}…` : line
}

/**
 * Open our menu only for a real selection inside this view; otherwise
 * let the event through to the browser.
 */
function onContextMenu(event: MouseEvent): void {
  const text = root.value ? selectedText(root.value, event.target) : ''

  if (!text.trim()) {
    selection.value = null
    event.stopPropagation()

    return
  }

  selection.value = classifySelection(text)
}

async function copy(): Promise<void> {
  if (!selection.value) {
    return
  }

  try {
    await navigator.clipboard.writeText(selection.value.text)
    ui.notify(t('shell.selection.copied'))
  } catch (error) {
    ui.fail(error)
  }
}

/**
 * Open the selection in the Decoder; a masked placeholder is refused
 * because it is not the value.
 */
function toDecoder(): void {
  if (!selection.value) {
    return
  }

  if (hasMaskedSecret(selection.value.text)) {
    ui.notify(t('shell.selection.maskedSecret'), 'danger')

    return
  }

  decoder.open(selection.value.text)

  if (route.path !== '/proxy') {
    void router.push({ path: '/proxy', query: { tool: 'decoder' } })
  }
}

/**
 * Quote the selection, exactly as shown, to the agent.
 */
function toAgent(): void {
  if (selection.value) {
    agent.attachText(selection.value.text, props.source)
  }
}

function inScope(host: string): boolean {
  return Boolean(workspace.current?.scope_rules.in.includes(host))
}
</script>

<template>
  <ContextMenu :modal="false">
    <ContextMenuTrigger as-child>
      <div ref="root" class="p-selection" @contextmenu.capture="onContextMenu">
        <slot />
      </div>
    </ContextMenuTrigger>

    <ContextMenuContent v-if="selection" class="w-64">
      <ContextMenuLabel class="p-selection__label">{{ preview(selection.text) }}</ContextMenuLabel>

      <ContextMenuItem @select="copy">
        <PIcon name="copy" :size="14" />
        {{ t('shell.selection.copy') }}
      </ContextMenuItem>

      <ContextMenuItem @select="toDecoder">
        <PIcon name="decoder" :size="14" />
        {{ t('shell.selection.decoder') }}
      </ContextMenuItem>

      <ContextMenuItem @select="toAgent">
        <PIcon name="agent" :size="14" />
        {{ t('shell.selection.agent') }}
      </ContextMenuItem>

      <template v-if="selection.host">
        <ContextMenuSeparator class="bg-hair" />

        <ContextMenuItem v-if="!inScope(selection.host)" :disabled="!workspace.current" @select="actions.addToScope(selection.host)">
          <PIcon name="target" :size="14" />
          <I18nT keypath="shell.selection.addScope" scope="global">
            <template #host><b class="p-selection__host">{{ selection.host }}</b></template>
          </I18nT>
        </ContextMenuItem>

        <ContextMenuItem v-else @select="actions.removeFromScope(selection.host)">
          <PIcon name="target" :size="14" />
          <I18nT keypath="shell.selection.removeScope" scope="global">
            <template #host><b class="p-selection__host">{{ selection.host }}</b></template>
          </I18nT>
        </ContextMenuItem>

        <ContextMenuItem :disabled="!workspace.current" @select="actions.excludeHost(selection.host)">
          <PIcon name="close" :size="14" />
          {{ t('shell.selection.exclude') }}
        </ContextMenuItem>
      </template>

      <slot name="actions" :selection="selection" />
    </ContextMenuContent>
  </ContextMenu>
</template>

<style scoped>
.p-selection {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-selection__label {
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  font-weight: 500;
  color: var(--fg-faint);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.p-selection__host {
  max-width: 130px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
}
</style>
