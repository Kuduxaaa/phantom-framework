<script setup lang="ts">
/**
 * Settings › Integrations: Slack and Linear first, then the webhooks
 * with their events, workspaces and how their deliveries went, the form
 * to add one, the signing secret shown once after creating or rotating,
 * and each webhook's delivery log, then the issue trackers. Every
 * webhook has the same actions on right click.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { webhooksApi } from '@/api/resources'
import type { Webhook, WebhookSecret } from '@/api/webhookTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { onMenuKey } from '@/utils/menuKey'
import { webhookMenu, type WebhookAction } from '@/utils/menus/webhook'
import PSettingsIntegrations from '../integrations/PSettingsIntegrations.vue'
import PWebhookDeliveries from './PWebhookDeliveries.vue'
import PSettingsTrackers from './PSettingsTrackers.vue'
import PWebhookForm from './PWebhookForm.vue'

const ui = useUiStore()

const hooks = ref<Webhook[] | null>(null)
const adding = ref<boolean>(false)
const secret = ref<WebhookSecret | null>(null)
const open = ref<number | null>(null)

async function load(): Promise<void> {
  try {
    hooks.value = await webhooksApi.list()
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)

function created(result: WebhookSecret): void {
  adding.value = false
  secret.value = result
  void load()
}

async function copySecret(): Promise<void> {
  if (secret.value) {
    await navigator.clipboard.writeText(secret.value.secret)
    ui.notify(t('settings.webhooks.copied'))
  }
}

async function act(action: WebhookAction, hook: Webhook): Promise<void> {
  try {
    if (action === 'deliveries') {
      open.value = open.value === hook.id ? null : hook.id

      return
    }

    if (action === 'ping') {
      await webhooksApi.ping(hook.id)
      ui.notify(t('settings.webhooks.pinged'))
      open.value = hook.id
    } else if (action === 'enable' || action === 'disable') {
      await webhooksApi.update(hook.id, { enabled: action === 'enable' })
      ui.notify(t('settings.webhooks.saved'))
    } else if (action === 'rotate') {
      secret.value = await webhooksApi.rotate(hook.id)
      ui.notify(t('settings.webhooks.rotated'))
    } else {
      await webhooksApi.remove(hook.id)
      ui.notify(t('settings.webhooks.removed'))
    }

    await load()
  } catch (error) {
    ui.fail(error)
  }
}
</script>

<template>
  <PSettingsIntegrations />

  <PSettingsCard icon="send" :title="t('settings.webhooks.card')" :text="t('settings.webhooks.cardText')">
    <div v-if="secret" class="p-webhooks__secret" role="alert">
      <p>{{ t('settings.webhooks.secret') }}</p>
      <code>{{ secret.secret }}</code>
      <div>
        <PButton size="sm" variant="ghost" @click="copySecret">{{ t('settings.webhooks.copy') }}</PButton>
        <PButton size="sm" @click="secret = null">{{ t('settings.webhooks.done') }}</PButton>
      </div>
    </div>

    <PWebhookForm v-if="adding" @created="created" @cancel="adding = false" />
    <div v-else class="p-webhooks__bar">
      <PButton size="sm" @click="adding = true"><PIcon name="plus" :size="13" />{{ t('settings.webhooks.add') }}</PButton>
    </div>

    <span v-if="hooks === null" class="phantom-skeleton p-webhooks__loading" aria-hidden="true" />
    <p v-else-if="!hooks.length && !adding" class="p-webhooks__empty">{{ t('settings.webhooks.empty') }}</p>

    <ul v-else class="p-webhooks__list" :aria-label="t('settings.webhooks.title')">
      <li v-for="hook in hooks" :key="hook.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <article class="p-webhooks__row" tabindex="0" :data-enabled="hook.enabled" @keydown="onMenuKey">
              <header>
                <strong>{{ hook.name }}</strong>
                <span v-if="!hook.enabled" class="p-webhooks__tag">{{ t('settings.webhooks.off') }}</span>
                <span class="p-webhooks__counts">
                  {{ t('settings.webhooks.delivered', { count: hook.delivered }) }}
                  <template v-if="hook.failing"> · <em>{{ t('settings.webhooks.failing', { count: hook.failing }) }}</em></template>
                </span>
                <PButton size="sm" variant="ghost" @click="act('ping', hook)">Ping</PButton>
                <PButton size="sm" variant="ghost" :aria-expanded="open === hook.id" @click="act('deliveries', hook)">{{ t('settings.webhooks.deliveries') }}</PButton>
              </header>
              <p class="p-webhooks__url">{{ hook.url }}</p>
              <p class="p-webhooks__events"><template v-if="hook.format !== 'phantom'">{{ hook.format }} · </template>{{ hook.events.join(' · ') }}</p>
              <PWebhookDeliveries v-if="open === hook.id" :webhook="hook" />
            </article>
          </ContextMenuTrigger>
          <PObjectMenu :items="webhookMenu(hook)" :label="hook.name" @pick="(action: WebhookAction) => act(action, hook)" />
        </ContextMenu>
      </li>
    </ul>
  </PSettingsCard>

  <PSettingsTrackers class="p-webhooks__trackers" />
</template>

<style scoped>
.p-webhooks__trackers {
  margin-top: 16px;
}

.p-webhooks__bar {
  display: flex;
  justify-content: flex-end;
}

.p-webhooks__loading {
  height: 80px;
  border-radius: var(--r-3);
}

.p-webhooks__empty {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-webhooks__secret {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--surface-1);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-webhooks__secret p {
  margin: 0;
  font-size: 12.5px;
  color: var(--fg);
}

.p-webhooks__secret code {
  font-family: var(--font-mono);
  font-size: 12px;
  word-break: break-all;
  color: var(--fg);
}

.p-webhooks__secret div {
  display: flex;
  gap: 8px;
}

.p-webhooks__list {
  display: flex;
  flex-direction: column;
  gap: 8px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-webhooks__row {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--surface-1);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-webhooks__row[data-enabled='false'] {
  background: transparent;
}

.p-webhooks__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-webhooks__row header {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-webhooks__row strong {
  font-size: 13.5px;
  font-weight: 500;
  color: var(--fg);
}

.p-webhooks__tag {
  padding: 1px 7px;
  border-radius: var(--r-1);
  font-size: 11px;
  color: var(--fg-muted);
  background: var(--hover);
}

.p-webhooks__counts {
  flex: 1;
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-webhooks__counts em {
  font-style: normal;
  color: var(--danger-text, var(--fg));
}

.p-webhooks__url,
.p-webhooks__events {
  margin: 0;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-muted);
  word-break: break-all;
}
</style>
