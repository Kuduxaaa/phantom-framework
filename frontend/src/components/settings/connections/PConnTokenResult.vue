<script setup lang="ts">
/**
 * The issued token, shown once: the plaintext with a copy button, then
 * what to do with it for the chosen client. Claude Code gets its
 * numbered live-channel steps holding this token; an MCP client gets
 * the MCP URL (editable, since the backend may also be reached
 * directly) and ready-to-copy configurations; a custom Bridge client
 * gets the Bridge address and the reference client. The other clients'
 * setups stay one click away. Nothing here is stored; closing the
 * composer drops the plaintext for good.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PInput from '@/components/atoms/PInput.vue'
import type { TokenIssued } from '@/api/connectionsTypes'
import type { BridgeClient } from '@/composables/useAiComposer'
import { t } from '@/i18n'
import { useMcpSwitchStore } from '@/stores/mcpSwitch'
import { useUiStore } from '@/stores/ui'
import { mcpUrl, snippets } from '@/utils/connections/snippets'
import PConnClaudeCode from './PConnClaudeCode.vue'
import '../ai/ai.css'
import './connections.css'

interface Props {
  issued:  TokenIssued
  rotated: boolean
  client?: BridgeClient
}

const props = withDefaults(defineProps<Props>(), { client: 'claude_code' })

const ui = useUiStore()
const mcp = useMcpSwitchStore()

const url = ref<string>(mcpUrl(window.location.origin))
const others = ref<boolean>(false)

const bridgeUrl = computed<string>(() => url.value.trim().replace(/\/mcp$/, '').replace(/\/api\/v1$/, ''))
const bridgeCommand = computed<string>(() => `PHANTOM_TOKEN=${props.issued.plaintext} python docs/examples/bridge_client.py --url ${bridgeUrl.value}`)

const direct = computed<boolean>(() => props.client === 'mcp' || props.client === 'codex')
const configs = computed(() => snippets(url.value.trim(), props.issued.plaintext, mcp.state?.launcher, props.client))

/**
 * Copy text to the clipboard and say so.
 */
async function copy(text: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text)
    ui.notify(t('connections.copy.copied', { what }))
  } catch {
    ui.notify(t('connections.copy.failed'), 'danger')
  }
}
</script>

<template>
  <section class="p-composer-section">
    <div class="p-token-result__once" role="status">
      <PIcon name="lock" :size="16" />
      <div>
        <strong>{{ t(rotated ? 'connections.token.onceRotated' : 'connections.token.onceNew', { name: issued.token.name }) }}</strong>
        <span v-if="rotated">{{ t('connections.token.rotatedText') }}</span>
        <span v-else>{{ t('connections.token.keptText') }}</span>
      </div>
    </div>

    <div class="p-token-result__secret">
      <code class="p-conn-mono" :aria-label="t('connections.token.aria')">{{ issued.plaintext }}</code>
      <PButton variant="accent" size="md" @click="copy(issued.plaintext, t('connections.copy.whatToken'))">
        <template #icon><PIcon name="copy" :size="14" /></template>
        {{ t('connections.token.copyToken') }}
      </PButton>
    </div>
  </section>

  <section v-if="client === 'claude_code'" class="p-composer-section">
    <PConnClaudeCode :token="issued.plaintext" :rotated="rotated" />
  </section>

  <section v-if="client === 'custom'" class="p-composer-section">
    <header class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('connections.token.bridgeTitle') }}</h3>
      <i18n-t keypath="connections.token.bridgeHint" tag="p" class="p-composer-section__hint">
        <template #header><code class="p-conn-mono">Authorization: Bearer</code></template>
        <template #endpoint><code class="p-conn-mono">{{ bridgeUrl }}/api/v1/bridge</code></template>
        <template #hello><code class="p-conn-mono">POST /hello</code></template>
      </i18n-t>
    </header>

    <article class="p-token-result__config">
      <header>
        <div><strong>{{ t('connections.token.reference') }}</strong><span>{{ t('connections.token.referenceText') }}</span></div>
        <PButton variant="secondary" size="sm" :aria-label="t('connections.token.referenceAria')" @click="copy(bridgeCommand, t('connections.copy.whatCommand'))">
          <template #icon><PIcon name="copy" :size="13" /></template>
          {{ t('common.actions.copy') }}
        </PButton>
      </header>
      <pre class="p-conn-mono">{{ bridgeCommand }}</pre>
    </article>
  </section>

  <section class="p-composer-section">
    <header class="p-composer-section__head p-ai-split-head">
      <div>
        <h3 class="p-composer-section__title">{{ client === 'codex' ? t('connections.token.addCodex') : client === 'mcp' ? t('connections.token.addMcp') : t('connections.token.otherClients') }}</h3>
        <i18n-t keypath="connections.token.urlHint" tag="p" class="p-composer-section__hint">
          <template #path><code class="p-conn-mono">/mcp</code></template>
        </i18n-t>
      </div>
      <PButton v-if="!direct" variant="ghost" size="sm" :aria-expanded="others" @click="others = !others">{{ others ? t('common.actions.hide') : t('common.actions.show') }}</PButton>
    </header>

    <template v-if="direct || others">
      <label class="p-token-result__url">
        <span>{{ t('connections.token.mcpUrl') }}</span>
        <PInput v-model="url" mono size="sm" />
      </label>

      <article v-for="(config, index) in configs" :key="config.key" class="p-token-result__config">
        <header>
          <div>
            <strong><span v-if="direct && configs.length > 1" class="p-token-result__num">{{ index + 1 }}</span>{{ config.label }}</strong>
            <span>{{ config.hint }}</span>
          </div>
          <PButton variant="secondary" size="sm" :aria-label="t('connections.token.copyConfigAria', { label: config.label })" @click="copy(config.text, t('connections.copy.whatConfig', { label: config.label }))">
            <template #icon><PIcon name="copy" :size="13" /></template>
            {{ t('common.actions.copy') }}
          </PButton>
        </header>
        <pre class="p-conn-mono">{{ config.text }}</pre>
      </article>
    </template>
  </section>
</template>

<style scoped>
.p-token-result__once {
  display: flex;
  gap: 12px;
  padding: 12px 14px;
  border-radius: var(--r-2);
  background: var(--accent-soft);
  box-shadow: inset 0 0 0 1px var(--accent-strong);
  color: var(--accent);
}

.p-token-result__once div {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.p-token-result__once strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-token-result__once span {
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-token-result__secret {
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-token-result__secret code {
  flex: 1;
  min-width: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  box-shadow: inset 0 0 0 1px var(--line-strong);
  font-size: var(--t-base);
  word-break: break-all;
  user-select: all;
}

.p-token-result__url {
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-token-result__url > :last-child {
  flex: 1;
}

.p-token-result__config {
  border-radius: var(--r-2);
  box-shadow: inset 0 0 0 1px var(--line);
  overflow: hidden;
}

.p-token-result__config header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 8px 10px 8px 12px;
  background: var(--surface-2);
}

.p-token-result__config header div {
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.p-token-result__config strong {
  font-size: var(--t-base);
  font-weight: 500;
}

.p-token-result__config span {
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-token-result__num {
  display: inline-grid;
  place-items: center;
  width: 18px;
  height: 18px;
  margin-right: 8px;
  border-radius: 50%;
  box-shadow: inset 0 0 0 1px var(--line-strong);
  font-size: var(--t-xs);
  color: var(--fg-muted);
}

.p-token-result__config pre {
  margin: 0;
  padding: 10px 12px;
  background: var(--bg-sunken);
  white-space: pre-wrap;
  word-break: break-all;
  line-height: 1.55;
  color: var(--fg-muted);
}
</style>
