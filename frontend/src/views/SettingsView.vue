<script setup lang="ts">
/**
 * Workstation settings that are not tied to one module, chosen with
 * `?section=` in the sidebar, which lists the sections while this page
 * is open (`PSettingsNav`): AI & Agents by default, Privacy (what leaves the screen of captured secrets),
 * Appearance (theme and language, kept on this device), Programs (the
 * bug bounty accounts), Diagnostics
 * (the state of every component of the running workstation), Plugins
 * (install, consent, disable, pin, uninstall), Webhooks (signed event
 * deliveries with their log) and AI & Agents (every model provider and external agent, their access
 * and activity, in one module with its own tabs) and Proxy & TLS (the
 * listener, the CA, upstream, capture and retention; `/proxy?tool=settings`
 * of the earlier address lands here).
 *
 * Addresses of the earlier Connections pages are rewritten to the tab
 * that now holds them (`utils/settingsSections.ts`).
 */

import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PFold from '@/components/molecules/PFold.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PSettingsAppearance from '@/components/settings/PSettingsAppearance.vue'
import PSettingsDiagnostics from '@/components/settings/PSettingsDiagnostics.vue'
import PSettingsUsage from '@/components/settings/PSettingsUsage.vue'
import PSettingsEnvironments from '@/components/settings/PSettingsEnvironments.vue'
import PSettingsScanDefaults from '@/components/settings/PSettingsScanDefaults.vue'
import PSettingsCves from '@/components/settings/PSettingsCves.vue'
import PSettingsPrograms from '@/components/settings/PSettingsPrograms.vue'
import PSettingsPlugins from '@/components/settings/PSettingsPlugins.vue'
import PPluginPublishers from '@/components/settings/PPluginPublishers.vue'
import PPluginCatalogs from '@/components/settings/PPluginCatalogs.vue'
import PSettingsWebhooks from '@/components/settings/webhooks/PSettingsWebhooks.vue'
import PProxySettings from '@/components/proxy/settings/PProxySettings.vue'
import PSettingsPrivacy from '@/components/settings/PSettingsPrivacy.vue'
import PAiModule from '@/components/settings/ai/PAiModule.vue'
import { t } from '@/i18n'
import { type AiTab, type SettingsSection, isLegacy, placeOf, queryOf } from '@/utils/settingsSections'

const route = useRoute()
const router = useRouter()

const place = computed(() => placeOf(route.query))

/**
 * Open a section, or a tab of AI & Agents.
 */
function go(section: SettingsSection, tab: AiTab = 'connections'): void {
  void router.push({ path: '/settings', query: queryOf(section, tab) })
}

/**
 * Drop the one-shot Add flag once the composer opened.
 */
function opened(): void {
  void router.replace({ path: '/settings', query: queryOf(place.value.section, place.value.tab) })
}

watch(() => route.query, (query) => {
  if (isLegacy(query)) {
    const next = placeOf(query)

    void router.replace({ path: '/settings', query: { ...queryOf(next.section, next.tab), ...(next.add ? { new: next.add } : {}) } })
  }
}, { immediate: true })
</script>

<template>
  <PMainPanel>
    <div v-if="place.section === 'privacy'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.privacy.title') }}</h1>
          <p>{{ t('settings.privacy.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsPrivacy />
      </div>
    </div>

    <div v-else-if="place.section === 'appearance'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.appearance.title') }}</h1>
          <p>{{ t('settings.appearance.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsAppearance />
      </div>
    </div>

    <div v-else-if="place.section === 'diagnostics'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.diagnostics.title') }}</h1>
          <p>{{ t('settings.diagnostics.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsDiagnostics />
        <PSettingsUsage />
      </div>
    </div>

    <div v-else-if="place.section === 'cves'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.cves.title') }}</h1>
          <p>{{ t('settings.cves.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsCves />
      </div>
    </div>

    <div v-else-if="place.section === 'plugins'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.plugins.title') }}</h1>
          <p>{{ t('settings.plugins.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsPlugins />

        <PFold :title="t('settings.plugins.trust')" :note="t('settings.plugins.trustNote')">
          <PPluginPublishers />
          <PPluginCatalogs />
        </PFold>
      </div>
    </div>

    <div v-else-if="place.section === 'webhooks'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.webhooks.title') }}</h1>
          <p>{{ t('settings.webhooks.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsWebhooks />
      </div>
    </div>

    <div v-else-if="place.section === 'scans'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.scans.title') }}</h1>
          <p>{{ t('settings.scans.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsScanDefaults />
      </div>
    </div>

    <div v-else-if="place.section === 'environments'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.environments.title') }}</h1>
          <p>{{ t('settings.environments.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsEnvironments />
      </div>
    </div>

    <div v-else-if="place.section === 'programs'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.programs.title') }}</h1>
          <p>{{ t('settings.programs.lead') }}</p>
        </div>
      </header>

      <div class="p-page__body">
        <PSettingsPrograms />
      </div>
    </div>

    <div v-else-if="place.section === 'proxy'" class="p-page p-settings-page">
      <header class="p-page__head">
        <div class="p-settings-head">
          <h1>{{ t('settings.proxy.title') }}</h1>
          <p>{{ t('settings.proxy.lead') }}</p>
        </div>
      </header>

      <PProxySettings />
    </div>

    <PAiModule v-else :tab="place.tab" :add="place.add" @tab="(tab) => go('ai', tab)" @opened="opened" />
  </PMainPanel>
</template>

<style scoped>
.p-settings-page {
  --page-width: var(--page-text);
  --proxy-settings-width: calc(var(--page-text) + 80px);
  --proxy-settings-pad: 24px 40px 120px;
  --proxy-settings-pad-phone: 16px 6px 96px;
}

.p-settings-head h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: var(--title);
  font-weight: 500;
  letter-spacing: -0.02em;
  color: var(--fg);
}

.p-settings-head p {
  margin: 6px 0 0;
  font-size: 13px;
  line-height: 1.55;
  color: var(--fg-subtle);
}
</style>
