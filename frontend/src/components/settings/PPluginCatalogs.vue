<script setup lang="ts">
/**
 * Settings › Plugins › Catalogs: catalogs the user added by address, and
 * their plugins with what to judge before installing: licence, source,
 * publisher, security contact, permissions, and Phantom's own trust
 * marks (signed by a trusted publisher, installed version). Installing
 * checks the package against the catalog's SHA-256; the plugin then
 * waits for consent like any other. Catalogs and entries have the same
 * actions on right click.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PFormField from '@/components/atoms/PFormField.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PInput from '@/components/atoms/PInput.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { pluginsApi } from '@/api/resources'
import type { CatalogEntry, PluginCatalog } from '@/api/pluginTypes'
import { t } from '@/i18n'
import { usePluginsStore } from '@/stores/plugins'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import type { MenuItem } from '@/utils/menus/types'
import { fmtRel } from '@/utils/time'

type CatalogAction = 'refresh' | 'remove'
type EntryAction = 'install' | 'source'

const ui = useUiStore()
const plugins = usePluginsStore()

const catalogs = ref<PluginCatalog[] | null>(null)
const url = ref<string>('')
const busy = ref<string | null>(null)

const CATALOG_MENU: MenuItem<CatalogAction>[] = [
  { id: 'refresh', label: t('settings.plugins.catalogs.refresh'), icon: 'refresh' },
  { id: 'remove', label: t('settings.plugins.catalogs.remove'), icon: 'trash', danger: true },
]

async function load(): Promise<void> {
  try {
    catalogs.value = await pluginsApi.catalogs()
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)

async function add(): Promise<void> {
  busy.value = 'add'

  try {
    const added = await pluginsApi.addCatalog(url.value.trim())

    ui.notify(t('settings.plugins.catalogs.added', { name: added.name }))
    url.value = ''
    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = null
  }
}

async function onCatalog(action: CatalogAction, catalog: PluginCatalog): Promise<void> {
  busy.value = `catalog:${catalog.id}`

  try {
    if (action === 'refresh') await pluginsApi.refreshCatalog(catalog.id)
    else await pluginsApi.removeCatalog(catalog.id)

    await load()
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = null
  }
}

/**
 * Install an entry, then show it in the plugin list for consent.
 */
async function install(catalog: PluginCatalog, entry: CatalogEntry): Promise<void> {
  busy.value = `entry:${catalog.id}:${entry.id}`

  try {
    const plugin = await pluginsApi.installFromCatalog(catalog.id, entry.id)

    ui.notify(t('settings.plugins.catalogs.installed', { name: plugin.name, version: plugin.version }))
    await Promise.all([load(), plugins.load()])
  } catch (error) {
    ui.fail(error)
  } finally {
    busy.value = null
  }
}

function entryMenu(entry: CatalogEntry): MenuItem<EntryAction>[] {
  return [
    { id: 'install', label: entry.installed_version ? t('settings.plugins.catalogs.update') : t('settings.plugins.catalogs.install'), icon: 'download' },
    { id: 'source', label: t('settings.plugins.catalogs.source'), icon: 'external' },
  ]
}

function onEntry(action: EntryAction, catalog: PluginCatalog, entry: CatalogEntry): void {
  if (action === 'install') void install(catalog, entry)
  else window.open(entry.source, '_blank', 'noopener,noreferrer')
}

function current(entry: CatalogEntry): boolean {
  return entry.installed_version === entry.version
}
</script>

<template>
  <PSettingsCard icon="layers" :title="t('settings.plugins.catalogs.title')" :text="t('settings.plugins.catalogs.text')">
    <form class="p-catalogs__form" @submit.prevent="add">
      <PFormField :label="t('settings.plugins.catalogs.url')"><PInput v-model="url" type="url" placeholder="https://plugins.example.org/catalog.json" /></PFormField>
      <PButton size="sm" type="submit" :disabled="busy === 'add' || !url.trim().startsWith('https://')">{{ t('settings.plugins.catalogs.add') }}</PButton>
    </form>

    <span v-if="catalogs === null" class="phantom-skeleton p-catalogs__loading" aria-hidden="true" />

    <p v-else-if="!catalogs.length" class="p-catalogs__empty">{{ t('settings.plugins.catalogs.empty') }}</p>

    <section v-for="catalog in catalogs ?? []" :key="catalog.id" class="p-catalogs__catalog" :aria-busy="busy === `catalog:${catalog.id}`">
      <ContextMenu :modal="false">
        <ContextMenuTrigger as-child>
          <header class="p-catalogs__head" tabindex="0" @keydown="onMenuKey">
            <strong>{{ catalog.name }}</strong>
            <small :title="catalog.url">{{ catalog.url }}<template v-if="catalog.fetched_at"> · {{ fmtRel(new Date(catalog.fetched_at)) }}</template></small>
            <PButton size="sm" variant="ghost" :disabled="busy !== null" @click="onCatalog('refresh', catalog)">{{ t('settings.plugins.catalogs.refresh') }}</PButton>
          </header>
        </ContextMenuTrigger>
        <PObjectMenu :items="CATALOG_MENU" :label="catalog.name" @pick="(action: CatalogAction) => onCatalog(action, catalog)" />
      </ContextMenu>

      <p v-if="catalog.error" class="p-catalogs__error">{{ catalog.error }}</p>

      <ul class="p-catalogs__entries" :aria-label="catalog.name">
        <li v-for="entry in catalog.entries" :key="entry.id">
          <ContextMenu :modal="false">
            <ContextMenuTrigger as-child>
              <article class="p-catalogs__entry" tabindex="0" @keydown="onMenuKey">
                <div class="p-catalogs__main">
                  <strong>{{ entry.name }} <small>{{ entry.version }}</small></strong>
                  <p v-if="entry.description">{{ entry.description }}</p>
                  <p class="p-catalogs__facts">
                    <span>{{ t('settings.plugins.by', { author: entry.publisher }) }}</span>
                    <span>{{ entry.license }}</span>
                    <span :title="t('settings.plugins.catalogs.securityHint')">{{ t('settings.plugins.catalogs.security') }} {{ entry.security }}</span>
                    <span>{{ entry.permissions.join(', ') || t('settings.plugins.catalogs.noPermissions') }}</span>
                  </p>
                </div>
                <div class="p-catalogs__side">
                  <span class="p-catalogs__mark" :data-signed="Boolean(entry.signed_by)" :title="entry.sha256">
                    <PIcon name="signature" :size="11" />
                    {{ entry.signed_by ? t('settings.plugins.signedBy', { name: entry.signed_by }) : t('settings.plugins.catalogs.notTrusted') }}
                  </span>
                  <span v-if="entry.installed_version" class="p-catalogs__mark">{{ t('settings.plugins.catalogs.installedVersion', { version: entry.installed_version }) }}</span>
                  <PButton size="sm" :disabled="busy !== null || current(entry)" @click="install(catalog, entry)">
                    {{ current(entry) ? t('settings.plugins.catalogs.current') : entry.installed_version ? t('settings.plugins.catalogs.update') : t('settings.plugins.catalogs.install') }}
                  </PButton>
                </div>
              </article>
            </ContextMenuTrigger>
            <PObjectMenu :items="entryMenu(entry)" :label="entry.name" @pick="(action: EntryAction) => onEntry(action, catalog, entry)" />
          </ContextMenu>
        </li>
      </ul>
    </section>
  </PSettingsCard>
</template>

<style scoped>
.p-catalogs__form {
  display: grid;
  grid-template-columns: 1fr auto;
  align-items: end;
  gap: 8px;
}

.p-catalogs__loading {
  display: block;
  height: 48px;
  border-radius: var(--r-2);
}

.p-catalogs__empty,
.p-catalogs__head small,
.p-catalogs__facts,
.p-catalogs__entry p {
  margin: 0;
  color: var(--fg-muted);
  font-size: var(--t-sm);
}

.p-catalogs__catalog {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.p-catalogs__head {
  display: grid;
  grid-template-columns: auto 1fr auto;
  align-items: center;
  gap: 10px;
}

.p-catalogs__head small {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.p-catalogs__error {
  margin: 0;
  color: var(--warn);
  font-size: var(--t-sm);
}

.p-catalogs__entries {
  display: flex;
  flex-direction: column;
  gap: 4px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-catalogs__entry {
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 12px;
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: var(--r-2);
}

.p-catalogs__entry:focus-visible,
.p-catalogs__head:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-catalogs__main {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.p-catalogs__main small {
  color: var(--fg-faint);
  font-weight: 400;
}

.p-catalogs__facts {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 12px;
}

.p-catalogs__side {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 6px;
}

.p-catalogs__mark {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  color: var(--fg-faint);
  font-size: var(--t-sm);
}

.p-catalogs__mark[data-signed='true'] {
  color: var(--ok);
}
</style>
