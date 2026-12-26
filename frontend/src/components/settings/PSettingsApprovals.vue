<script setup lang="ts">
/**
 * Whether agents ask before starting scans and Intruder attacks, and
 * the requests waiting for you. An approval lets that agent start that
 * operation against that host once, within an hour; agents cannot
 * approve or change this. Every request has the same actions on right
 * click.
 */

import { computed, onMounted, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PChoiceList, { type Choice } from '@/components/molecules/PChoiceList.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PSettingsCard from '@/components/proxy/settings/PSettingsCard.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import { approvalsApi } from '@/api/resources'
import type { ApprovalMode, TestingApproval } from '@/api/approvalTypes'
import { t } from '@/i18n'
import { useUiStore } from '@/stores/ui'
import { approvalMenu, type ApprovalAction } from '@/utils/menus/approval'
import { onMenuKey } from '@/utils/menuKey'
import { fmtRel } from '@/utils/time'

const CHOICES = computed<Choice<ApprovalMode>[]>(() => [
  { value: 'ask', title: t('settings.approvals.ask'), text: t('settings.approvals.askText'), recommended: true },
  { value: 'allowed', title: t('settings.approvals.allowed'), text: t('settings.approvals.allowedText') },
])

const ui = useUiStore()

const mode = ref<ApprovalMode | null>(null)
const requests = ref<TestingApproval[]>([])
const saving = ref<boolean>(false)

const pending = computed<TestingApproval[]>(() => requests.value.filter((item) => item.status === 'pending'))
const recent = computed<TestingApproval[]>(() => requests.value.filter((item) => item.status !== 'pending').slice(0, 5))

async function load(): Promise<void> {
  try {
    const [current, listed] = await Promise.all([approvalsApi.mode(), approvalsApi.list()])

    mode.value = current.mode
    requests.value = listed
  } catch (error) {
    ui.fail(error)
  }
}

onMounted(load)

async function save(value: ApprovalMode): Promise<void> {
  const previous = mode.value

  mode.value = value
  saving.value = true

  try {
    mode.value = (await approvalsApi.saveMode(value)).mode
  } catch (error) {
    mode.value = previous
    ui.fail(error)
  } finally {
    saving.value = false
  }
}

async function decide(action: ApprovalAction, item: TestingApproval): Promise<void> {
  try {
    const decided = await approvalsApi.decide(item.id, action === 'approve')

    requests.value = requests.value.map((row) => (row.id === decided.id ? decided : row))
    ui.notify(action === 'approve' ? t('settings.approvals.approved') : t('settings.approvals.denied'))
  } catch (error) {
    ui.fail(error)
    void load()
  }
}

function what(item: TestingApproval): string {
  if (item.operation === 'browser') {
    return t('settings.approvals.browser', { host: item.host, detail: item.detail ?? '' })
  }

  if (item.operation === 'host') {
    return t('settings.approvals.host', { host: item.host })
  }

  return t(item.operation === 'scan' ? 'settings.approvals.scan' : 'settings.approvals.attack', { host: item.host })
}
</script>

<template>
  <PSettingsCard icon="shield" :title="t('settings.approvals.title')" :text="t('settings.approvals.text')">
    <PChoiceList v-if="mode" :model-value="mode" :choices="CHOICES" :label="t('settings.approvals.label')" :disabled="saving" @update:model-value="save" />
    <span v-else class="phantom-skeleton p-approvals__loading" aria-hidden="true" />

    <ul v-if="pending.length" class="p-approvals__list" :aria-label="t('settings.approvals.waiting')">
      <li v-for="item in pending" :key="item.id">
        <ContextMenu :modal="false">
          <ContextMenuTrigger as-child>
            <div class="p-approvals__row" tabindex="0" @keydown="onMenuKey">
              <span class="p-approvals__main">
                <strong>{{ what(item) }}</strong>
                <small>{{ item.agent_label ?? t('settings.approvals.agent') }} · {{ fmtRel(new Date(item.created_at)) }}</small>
              </span>
              <PButton size="sm" variant="ghost" @click="decide('deny', item)">{{ t('settings.approvals.deny') }}</PButton>
              <PButton size="sm" @click="decide('approve', item)">{{ t('settings.approvals.approve') }}</PButton>
            </div>
          </ContextMenuTrigger>
          <PObjectMenu :items="approvalMenu()" :label="what(item)" @pick="(action: ApprovalAction) => decide(action, item)" />
        </ContextMenu>
      </li>
    </ul>

    <p v-else-if="mode === 'ask'" class="p-approvals__empty">{{ t('settings.approvals.none') }}</p>

    <ul v-if="recent.length" class="p-approvals__recent" :aria-label="t('settings.approvals.recent')">
      <li v-for="item in recent" :key="item.id">{{ what(item) }} · <span :data-status="item.status">{{ t(`settings.approvals.status.${item.status}`) }}</span></li>
    </ul>
  </PSettingsCard>
</template>

<style scoped>
.p-approvals__loading {
  height: 120px;
  border-radius: var(--r-3);
}

.p-approvals__list {
  display: flex;
  flex-direction: column;
  gap: 6px;
  margin: 14px 0 0;
  padding: 0;
  list-style: none;
}

.p-approvals__row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 10px 12px;
  border-radius: var(--r-2);
  box-shadow: inset 0 0 0 1px var(--line);
  background: var(--surface-1);
}

.p-approvals__row:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-approvals__main {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}

.p-approvals__main strong {
  font-size: 13px;
  font-weight: 500;
  color: var(--fg);
}

.p-approvals__main small {
  font-size: 12px;
  color: var(--fg-muted);
}

.p-approvals__empty {
  margin: 12px 0 0;
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-approvals__recent {
  display: flex;
  flex-direction: column;
  gap: 3px;
  margin: 12px 0 0;
  padding: 0;
  list-style: none;
  font-size: 12px;
  color: var(--fg-muted);
}

.p-approvals__recent [data-status='approved'],
.p-approvals__recent [data-status='used'] {
  color: var(--success-text, var(--fg));
}

.p-approvals__recent [data-status='denied'] {
  color: var(--danger-text, var(--fg));
}
</style>
