<script setup lang="ts">
/**
 * Settings › Plugins: install a package, review what a plugin asks for
 * and enable it, disable, pin or uninstall it. A plugin waiting for
 * consent shows its permissions in plain words next to "Grant and
 * enable"; a plugin disabled after failures shows its last error. Every
 * plugin has the same actions on right click.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { Plugin } from '@/api/pluginTypes'
import { t } from '@/i18n'
import { usePluginsStore } from '@/stores/plugins'
import { pluginMenu, type PluginAction } from '@/utils/menus/plugin'
import { onMenuKey } from '@/utils/menuKey'
import { fmtRel } from '@/utils/time'

const store = usePluginsStore()
const picker = ref<HTMLInputElement | null>(null)

onMounted(() => void store.load())

/**
 * Install the chosen package, with its `.sig` when both were chosen.
 */
async function picked(event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const files = Array.from(input.files ?? [])
  const file = files.find((item) => !item.name.endsWith('.sig'))
  const signature = files.find((item) => item.name.endsWith('.sig'))

  input.value = ''

  if (file) {
    await store.install(file, signature)
  }
}

function act(action: PluginAction, plugin: Plugin): void {
  if (action === 'enable') void store.enable(plugin)
  else if (action === 'disable') void store.disable(plugin)
  else if (action === 'pin') void store.pin(plugin, true)
  else if (action === 'unpin') void store.pin(plugin, false)
  else void store.uninstall(plugin)
}

function state(plugin: Plugin): string {
  if (plugin.enabled) {
    return t('settings.plugins.enabled')
  }

  return t(`settings.plugins.reasons.${plugin.disabled_reason ?? 'user'}`, { count: plugin.failures })
}

function waiting(plugin: Plugin): boolean {
  return !plugin.enabled && (plugin.disabled_reason === 'new' || plugin.disabled_reason === 'permissions')
}
</script>

<template>
  <PSettingsCard icon="plug" :title="t('settings.plugins.title')" :text="t('settings.plugins.isolation')">
    <div class="p-plugins__bar">
      <input ref="picker" type="file" multiple accept=".zip,application/zip,.sig" class="p-plugins__file" :aria-label="t('settings.plugins.choose')" @change="picked" />
      <PButton size="sm" :disabled="store.busy === 'install'" @click="picker?.click()">
        <PIcon name="upload" :size="13" />
        {{ store.busy === 'install' ? t('settings.plugins.installing') : t('settings.plugins.install') }}
      </PButton>
    </div>

    <span v-if="!store.loaded" class="phantom-skeleton p-plugins__loading" aria-hidden="true" />

    <p v-else-if="!store.plugins.length" class="p-plugins__empty">{{ t('settings.plugins.empty') }}</p>

    <ul v-else class="p-plugins__list" :aria-label="t('settings.plugins.title')">
      <li v-for="plugin in store.plugins" :key="plugin.plugin_id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <article class="p-plugins__row" tabindex="0" :data-enabled="plugin.enabled" :aria-busy="store.busy === plugin.plugin_id" @keydown="onMenuKey">
              <header class="p-plugins__head">
                <span class="p-plugins__name">
                  <strong>{{ plugin.name }}</strong>
                  <small>
                    {{ plugin.version }}<template v-if="plugin.previous_version"> · {{ t('settings.plugins.from', { version: plugin.previous_version }) }}</template>
                    <template v-if="plugin.author"> · {{ t('settings.plugins.by', { author: plugin.author }) }}</template>
                    <template v-if="plugin.license"> · {{ plugin.license }}</template>
                  </small>
                </span>
                <span v-if="plugin.pinned" class="p-plugins__tag"><PIcon name="lock" :size="11" />{{ t('settings.plugins.pinned') }}</span>
                <span class="p-plugins__state" :data-state="plugin.enabled ? 'on' : plugin.disabled_reason">{{ state(plugin) }}</span>
              </header>

              <p v-if="plugin.description" class="p-plugins__text">{{ plugin.description }}</p>

              <p class="p-plugins__adds">
                <span class="p-plugins__label">{{ t('settings.plugins.adds') }}</span>
                <span v-for="item in plugin.contributions" :key="`${item.kind}:${item.id}`" class="p-plugins__chip">
                  {{ t(`settings.plugins.kinds.${item.kind}`) }} · {{ item.label }}
                </span>
              </p>

              <div v-if="waiting(plugin)" class="p-plugins__consent">
                <span class="p-plugins__label">{{ t('settings.plugins.asks') }}</span>
                <ul>
                  <li v-for="permission in plugin.permissions" :key="permission.id" :data-granted="permission.granted">
                    <PIcon :name="permission.granted ? 'check' : 'key'" :size="12" />
                    {{ permission.description }}
                  </li>
                </ul>
                <PButton size="sm" :disabled="store.busy === plugin.plugin_id" @click="store.enable(plugin)">{{ t('settings.plugins.enable') }}</PButton>
              </div>

              <p v-if="plugin.last_error" class="p-plugins__error">
                <span class="p-plugins__label">{{ t('settings.plugins.lastError') }}<template v-if="plugin.last_error_at"> · {{ fmtRel(new Date(plugin.last_error_at)) }}</template></span>
                <code>{{ plugin.last_error }}</code>
              </p>

              <footer class="p-plugins__foot">
                <span :title="plugin.digest">{{ t('settings.plugins.digest') }} {{ plugin.digest.slice(0, 16) }}</span>
                <span class="p-plugins__signer" :data-signed="Boolean(plugin.signed_by)" :title="plugin.signer_key ?? ''">
                  <PIcon name="signature" :size="11" />
                  {{ plugin.signed_by ? t('settings.plugins.signedBy', { name: plugin.signed_by }) : t('settings.plugins.unsigned') }}
                </span>
                <PButton v-if="plugin.enabled" size="sm" variant="ghost" :disabled="store.busy === plugin.plugin_id" @click="store.disable(plugin)">{{ t('settings.plugins.disable') }}</PButton>
                <PButton v-else-if="!waiting(plugin)" size="sm" variant="ghost" :disabled="store.busy === plugin.plugin_id" @click="store.enable(plugin)">{{ t('settings.plugins.enableAgain') }}</PButton>
              </footer>
            </article>
          </ContextMenuTrigger>
          <PObjectMenu :items="pluginMenu(plugin)" :label="plugin.name" @pick="(action: PluginAction) => act(action, plugin)" />
        </ContextMenu>
      </li>
    </ul>
  </PSettingsCard>
</template>

<style scoped>
.p-plugins__bar {
  display: flex;
  justify-content: flex-end;
}

.p-plugins__file {
  display: none;
}

.p-plugins__signer {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--fg-faint);
}

.p-plugins__signer[data-signed='true'] {
  color: var(--success-text);
}

.p-plugins__loading {
  height: 96px;
  border-radius: var(--r-3);
}

.p-plugins__empty {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-plugins__list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-plugins__row {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 14px 16px;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  background: var(--surface-1);
}

.p-plugins__row[data-enabled='false'] {
  background: transparent;
}

.p-plugins__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-plugins__row[aria-busy='true'] {
  opacity: 0.6;
}

.p-plugins__head {
  display: flex;
  align-items: flex-start;
  gap: 8px;
}

.p-plugins__name {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.p-plugins__name strong {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-plugins__name small {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-muted);
}

.p-plugins__tag,
.p-plugins__state {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  gap: 4px;
  height: 20px;
  padding: 0 8px;
  border-radius: var(--r-1);
  font-size: 11px;
  font-weight: 500;
  color: var(--fg-muted);
  background: var(--hover);
}

.p-plugins__state[data-state='on'] {
  color: var(--success-text, var(--fg));
}

.p-plugins__state[data-state='failures'],
.p-plugins__state[data-state='permissions'],
.p-plugins__state[data-state='new'] {
  color: var(--warn-text, var(--fg));
}

.p-plugins__text {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.5;
  color: var(--fg-muted);
}

.p-plugins__label {
  font-size: 11px;
  font-weight: 500;
  letter-spacing: 0.04em;
  color: var(--fg-faint);
}

.p-plugins__adds {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin: 0;
}

.p-plugins__chip {
  padding: 2px 8px;
  border-radius: var(--r-1);
  font-size: 11.5px;
  color: var(--fg);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-plugins__consent {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
  padding: 12px;
  border-radius: var(--r-2);
  background: var(--surface-2);
}

.p-plugins__consent ul {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-plugins__consent li {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  color: var(--fg);
}

.p-plugins__consent li[data-granted='true'] {
  color: var(--fg-muted);
}

.p-plugins__error {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
}

.p-plugins__error code {
  font-family: var(--font-mono);
  font-size: 11.5px;
  line-height: 1.5;
  color: var(--danger-text, var(--fg));
  white-space: pre-wrap;
  word-break: break-word;
}

.p-plugins__foot {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: var(--font-mono);
  font-size: 11px;
  color: var(--fg-faint);
}

.p-plugins__foot span {
  flex: 1;
}
</style>
