<script setup lang="ts">
/**
 * Body views that enabled plugins add, for a captured request or
 * response: one chip per renderer that handles the body's media type.
 * Choosing one asks the backend to run it and shows the plain text it
 * returns below (never as HTML). The body reaches the plugin under the
 * export policy, masked unless the user may and chose to reveal, exactly
 * like a download (`docs/plugins/security.md`).
 */

import { computed, ref, watch } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { pluginsApi } from '@/api/resources'
import type { PluginContribution } from '@/api/pluginTypes'
import type { PayloadFlowPart } from '@/api/payloadTypes'
import { usePluginsStore } from '@/stores/plugins'
import { useRedactionStore } from '@/stores/redaction'
import { useVaultsStore } from '@/stores/vaults'
import { mediaMatches } from '@/utils/plugins'

interface Props {
  flowId:      number
  part:        PayloadFlowPart
  contentType: string
}

const props = defineProps<Props>()

const plugins = usePluginsStore()
const redaction = useRedactionStore()
const vaults = useVaultsStore()

const shown = ref<PluginContribution | null>(null)
const text = ref<string>('')
const masked = ref<boolean>(false)
const failure = ref<string | null>(null)
const loading = ref<boolean>(false)

void plugins.ensure()

const side = computed<'request' | 'response' | null>(() => {
  if (props.part === 'request' || props.part === 'request_body') return 'request'
  if (props.part === 'response' || props.part === 'response_body') return 'response'

  return null
})

const renderers = computed<PluginContribution[]>(() => {
  const type = (props.contentType.split(';', 1)[0] ?? '').trim().toLowerCase()

  return side.value ? plugins.renderers.filter((item) => item.media_types.some((pattern) => mediaMatches(pattern, type))) : []
})

watch(() => [props.flowId, props.part], () => close())

function close(): void {
  shown.value = null
  text.value = ''
  failure.value = null
}

async function show(renderer: PluginContribution): Promise<void> {
  if (shown.value?.plugin === renderer.plugin && shown.value.id === renderer.id) {
    close()

    return
  }

  const vaultId = vaults.activeId

  if (vaultId === null || side.value === null) {
    return
  }

  shown.value = renderer
  loading.value = true
  failure.value = null

  try {
    const policy = await redaction.ensure()
    const reveal = policy?.export.mode === 'ask' ? false : undefined
    const result = await pluginsApi.render(vaultId, props.flowId, side.value, renderer.plugin, renderer.id, reveal)

    text.value = result.text
    masked.value = result.masked
  } catch (error) {
    failure.value = error instanceof Error ? error.message : String(error)
    void plugins.load()
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div v-if="renderers.length" class="p-msg-plugins">
    <div class="p-msg-plugins__bar" role="group" aria-label="Plugin views">
      <PIcon name="plug" :size="12" />
      <button
        v-for="renderer in renderers"
        :key="`${renderer.plugin}:${renderer.id}`"
        type="button"
        class="p-msg-plugins__chip"
        :aria-pressed="shown?.plugin === renderer.plugin && shown?.id === renderer.id"
        :title="`${renderer.label} · ${renderer.plugin_name}`"
        @click="show(renderer)"
      >
        {{ renderer.label }}
      </button>
    </div>

    <div v-if="shown" class="p-msg-plugins__out" :aria-busy="loading">
      <header>
        <span>{{ shown.label }} · {{ shown.plugin_name }}<template v-if="masked && !failure"> · credentials masked</template></span>
        <button type="button" aria-label="Close plugin view" @click="close"><PIcon name="close" :size="12" /></button>
      </header>
      <span v-if="loading" class="phantom-skeleton p-msg-plugins__loading" aria-hidden="true" />
      <p v-else-if="failure" class="p-msg-plugins__error" role="alert">{{ failure }}</p>
      <pre v-else>{{ text }}</pre>
    </div>
  </div>
</template>

<style scoped>
.p-msg-plugins {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 6px 12px;
  border-bottom: 1px solid var(--line);
}

.p-msg-plugins__bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  color: var(--fg-faint);
}

.p-msg-plugins__chip {
  height: 22px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: 11.5px;
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-msg-plugins__chip:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-msg-plugins__chip[aria-pressed='true'] {
  color: var(--fg);
  background: var(--hover);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-msg-plugins__out {
  display: flex;
  flex-direction: column;
  max-height: 320px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
}

.p-msg-plugins__out header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 6px 10px;
  font-size: 11px;
  color: var(--fg-faint);
}

.p-msg-plugins__out pre {
  margin: 0;
  padding: 4px 12px 12px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.55;
  color: var(--fg);
  white-space: pre-wrap;
  word-break: break-word;
}

.p-msg-plugins__loading {
  height: 60px;
  margin: 4px 12px 12px;
  border-radius: var(--r-2);
}

.p-msg-plugins__error {
  margin: 0;
  padding: 4px 12px 12px;
  font-size: 12px;
  color: var(--danger-text, var(--fg));
}
</style>
