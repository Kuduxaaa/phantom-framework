<script setup lang="ts">
/**
 * Settings › Programs: the bug bounty accounts whose programs Phantom
 * reads. Connect one, sync it, see why it stopped working, disconnect
 * it. The programs themselves are on the Programs page.
 */

import { onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'
import type { BountyAccount } from '@/api/bountyTypes'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PProgramConnect from '@/components/programs/PProgramConnect.vue'
import { t, tn } from '@/i18n'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { ACCOUNT_STATUS, platformLabel } from '@/utils/bounty'

const bounty = useBountyStore()
const ui = useUiStore()

const adding = ref<boolean>(false)
const leaving = ref<BountyAccount | null>(null)

async function attempt(work: () => Promise<unknown>, done?: string): Promise<void> {
  try {
    await work()

    if (done) {
      ui.notify(done)
    }
  } catch (error) {
    ui.fail(error)
  }
}

function disconnect(): void {
  const account = leaving.value

  leaving.value = null

  if (account) {
    void attempt(() => bounty.disconnect(account.id))
  }
}

onMounted(() => attempt(bounty.load))
</script>

<template>
  <div v-if="!bounty.ready" role="status" aria-busy="true" :aria-label="t('settings.programs.title')" />

  <PProgramConnect v-else-if="!bounty.accounts.length" class="p-set-programs__connect" />

  <div v-else class="p-set-programs">
    <ul>
      <li v-for="account in bounty.accounts" :key="account.id">
        <span class="p-set-programs__dot" :class="{ 'is-bad': account.status !== 'connected' }" aria-hidden="true" />
        <div class="p-set-programs__who">
          <strong>{{ platformLabel(account.provider) }}</strong>
          <span>{{ account.username }}</span>
          <small v-if="account.status !== 'connected'" class="is-bad">{{ account.status_message ?? ACCOUNT_STATUS[account.status] }}</small>
        </div>
        <PButton variant="secondary" size="sm" :disabled="bounty.syncing" @click="attempt(() => bounty.sync(account.id), t('settings.programs.synced'))">{{ bounty.syncing ? t('settings.programs.syncing') : t('settings.programs.sync') }}</PButton>
        <PButton variant="ghost" size="sm" @click="leaving = account">{{ t('settings.programs.disconnect') }}</PButton>
      </li>
    </ul>

    <footer>
      <PButton variant="secondary" @click="adding = true"><template #icon><PIcon name="plus" :size="12" /></template>{{ t('settings.programs.add') }}</PButton>
      <RouterLink to="/programs">{{ t('settings.programs.browse') }} · {{ tn('settings.programs.count', bounty.total) }}</RouterLink>
    </footer>
  </div>

  <PComposer v-model:open="adding" :title="t('settings.programs.add')"><PProgramConnect @connected="adding = false" /></PComposer>

  <PComposer :open="leaving !== null" :title="t('settings.programs.confirm', { name: leaving?.label ?? '' })" :description="t('settings.programs.confirmText')" @update:open="(value) => !value && (leaving = null)">
    <template #footer>
      <PButton variant="ghost" size="md" @click="leaving = null">{{ t('settings.programs.cancel') }}</PButton>
      <PButton variant="primary" size="md" @click="disconnect">{{ t('settings.programs.disconnect') }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-set-programs__connect {
  max-width: 420px;
}

.p-set-programs ul {
  margin: 0;
  padding: 0;
  border-radius: var(--r-3);
  box-shadow: inset 0 0 0 1px var(--line);
  list-style: none;
}

.p-set-programs li {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 14px 16px;
}

.p-set-programs li + li {
  border-top: 1px solid var(--line);
}

.p-set-programs__dot {
  flex-shrink: 0;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--ok);
}

.p-set-programs__dot.is-bad {
  background: var(--warn);
}

.p-set-programs__who {
  flex: 1;
  min-width: 0;
  display: grid;
  gap: 2px;
  font-size: 13px;
  color: var(--fg-subtle);
}

.p-set-programs__who strong {
  font-size: 14px;
  font-weight: 500;
  color: var(--fg);
}

.p-set-programs__who .is-bad {
  color: var(--warn);
}

.p-set-programs footer {
  display: flex;
  align-items: center;
  gap: 16px;
  margin-top: 16px;
  font-size: 13px;
}

.p-set-programs footer a {
  color: var(--fg-subtle);
}

.p-set-programs footer a:hover {
  color: var(--fg);
}
</style>
