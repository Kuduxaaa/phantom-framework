<script setup lang="ts">
/**
 * A webhook's delivery log, newest first: event, status, attempts, what
 * answered and when the next retry runs, with "Send again" on each.
 */

import { onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { webhooksApi } from '@/api/resources'
import type { Webhook, WebhookDelivery } from '@/api/webhookTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { fmtRel } from '@/utils/time'
import { answerOf } from '@/utils/webhooks'

interface Props {
  webhook: Webhook
}

const props = defineProps<Props>()

const ui = useUiStore()

const rows = ref<WebhookDelivery[] | null>(null)

async function load(): Promise<void> {
  try {
    rows.value = await webhooksApi.deliveries(props.webhook.id)
  } catch (error) {
    ui.fail(error)
  }
}

async function resend(delivery: WebhookDelivery): Promise<void> {
  try {
    await webhooksApi.redeliver(props.webhook.id, delivery.id)
    ui.notify(t('settings.webhooks.resent'))
    window.setTimeout(() => void load(), 1500)
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)

defineExpose({ load })
</script>

<template>
  <div class="p-webhook-log">
    <span v-if="rows === null" class="phantom-skeleton p-webhook-log__loading" aria-hidden="true" />
    <p v-else-if="!rows.length" class="p-webhook-log__empty">{{ t('settings.webhooks.noDeliveries') }}</p>
    <table v-else class="p-webhook-log__table" :aria-label="t('settings.webhooks.deliveries')">
      <tbody>
        <tr v-for="row in rows" :key="row.id" :data-status="row.status">
          <td class="p-webhook-log__event">{{ row.event }}</td>
          <td>{{ t(`settings.webhooks.status.${row.status}`) }}</td>
          <td class="p-webhook-log__mono" :title="row.error ?? undefined">{{ answerOf(row) }}</td>
          <td>{{ t('settings.webhooks.attempts', { count: row.attempts }) }}</td>
          <td>{{ row.status === 'pending' && row.next_attempt_at ? t('settings.webhooks.next', { time: fmtRel(new Date(row.next_attempt_at)) }) : fmtRel(new Date(row.created_at)) }}</td>
          <td class="p-webhook-log__action"><PButton size="sm" variant="ghost" @click="resend(row)">Send again</PButton></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

<style scoped>
.p-webhook-log__loading {
  display: block;
  height: 60px;
  border-radius: var(--r-2);
}

.p-webhook-log__empty {
  margin: 0;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-webhook-log__table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
  color: var(--fg-muted);
}

.p-webhook-log__table td {
  padding: 5px 8px 5px 0;
  border-top: 1px solid var(--line);
  white-space: nowrap;
}

.p-webhook-log__event,
.p-webhook-log__mono {
  font-family: var(--font-mono);
  color: var(--fg);
}

.p-webhook-log__table tr[data-status='failed'] td {
  color: var(--danger-text, var(--fg));
}

.p-webhook-log__table tr[data-status='pending'] td {
  color: var(--warn-text, var(--fg));
}

.p-webhook-log__action {
  text-align: right;
}
</style>
