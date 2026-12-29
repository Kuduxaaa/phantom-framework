<script setup lang="ts">
/**
 * Settings › Programs: the bug bounty platforms in one list. One without
 * an account connects right under its row; one with an account is synced
 * or disconnected there, and says why it stopped working. The programs
 * themselves are on the Programs page, which appears with the first
 * account.
 */

import { computed, onMounted, ref } from 'vue'
import { RouterLink } from 'vue-router'
import type { BountyAccount, BountyProvider } from '@/api/bountyTypes'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import PProgramConnect from '@/components/programs/PProgramConnect.vue'
import { t } from '@/i18n'
import { useBountyStore } from '@/stores/bounty'
import { useUiStore } from '@/stores/ui'
import { ACCOUNT_STATUS, PLATFORMS, platformLabel } from '@/utils/bounty'

const bounty = useBountyStore()
const ui = useUiStore()

const adding = ref<boolean>(false)
const leaving = ref<BountyAccount | null>(null)
const opened = ref<BountyProvider | null>(null)

const free = computed(() => PLATFORMS.filter((item) => !bounty.accounts.some((account) => account.provider === item.value)))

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

  <div v-else class="p-set-programs">
    <ul>
      <li v-for="account in bounty.accounts" :key="account.id">
        <div class="p-set-programs__row">
          <span class="p-set-programs__mark" aria-hidden="true">{{ platformLabel(account.provider).charAt(0) }}</span>
          <div class="p-set-programs__who">
            <strong>{{ platformLabel(account.provider) }}</strong>
            <span v-if="account.status === 'connected'"><i aria-hidden="true" />{{ account.username }}</span>
            <span v-else class="is-bad">{{ account.username }} · {{ account.status_message ?? ACCOUNT_STATUS[account.status] }}</span>
          </div>
          <PButton variant="ghost" size="sm" @click="leaving = account">{{ t('settings.programs.disconnect') }}</PButton>
          <PButton variant="secondary" size="sm" :disabled="bounty.syncing" @click="attempt(() => bounty.sync(account.id), t('settings.programs.synced'))">{{ bounty.syncing ? t('settings.programs.syncing') : t('settings.programs.sync') }}</PButton>
        </div>
      </li>

      <li v-for="item in free" :key="item.value">
        <div class="p-set-programs__row">
          <span class="p-set-programs__mark is-off" aria-hidden="true">{{ item.label.charAt(0) }}</span>
          <div class="p-set-programs__who">
            <strong>{{ item.label }}</strong>
            <span>{{ t('settings.programs.off') }}</span>
          </div>
          <PButton v-if="opened !== item.value" variant="secondary" size="sm" :aria-label="`${t('settings.programs.connect')} ${item.label}`" @click="opened = item.value">{{ t('settings.programs.connect') }}</PButton>
        </div>
        <PProgramConnect v-if="opened === item.value" class="p-set-programs__form" :provider="item.value" @connected="opened = null" @cancel="opened = null" />
      </li>
    </ul>

    <footer v-if="bounty.accounts.length">
      <RouterLink to="/programs">{{ t('settings.programs.browse') }} · {{ bounty.total.toLocaleString() }}</RouterLink>
      <button v-if="!free.length" type="button" @click="adding = true">{{ t('settings.programs.add') }}</button>
    </footer>
  </div>

  <PComposer v-model:open="adding" :title="t('settings.programs.add')"><PProgramConnect @connected="adding = false" @cancel="adding = false" /></PComposer>

  <PComposer :open="leaving !== null" :title="t('settings.programs.confirm', { name: leaving?.label ?? '' })" :description="t('settings.programs.confirmText')" @update:open="(value) => !value && (leaving = null)">
    <template #footer>
      <PButton variant="ghost" size="md" @click="leaving = null">{{ t('settings.programs.cancel') }}</PButton>
      <PButton variant="primary" size="md" @click="disconnect">{{ t('settings.programs.disconnect') }}</PButton>
    </template>
  </PComposer>
</template>

<style scoped>
.p-set-programs ul {
  margin: 0;
  padding: 0;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
  list-style: none;
}

.p-set-programs li + li {
  border-top: 1px solid var(--line);
}

.p-set-programs__row {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 16px;
}

.p-set-programs__mark {
  display: grid;
  place-items: center;
  flex-shrink: 0;
  width: 40px;
  height: 40px;
  margin-right: 6px;
  border-radius: var(--r-3);
  background: var(--selected);
  font-size: var(--t-lg);
  font-weight: 500;
  color: var(--fg);
}

.p-set-programs__mark.is-off {
  background: var(--hover);
  color: var(--fg-faint);
}

.p-set-programs__who {
  flex: 1;
  min-width: 0;
  display: grid;
  gap: 2px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-set-programs__who strong {
  font-size: var(--t-md);
  font-weight: 500;
  color: var(--fg);
}

.p-set-programs__who i {
  display: inline-block;
  width: 7px;
  height: 7px;
  margin-right: 7px;
  border-radius: 50%;
  background: var(--ok);
}

.p-set-programs__who .is-bad {
  color: var(--warn);
}

.p-set-programs__form {
  padding: 2px 16px 18px 70px;
}

.p-set-programs footer {
  display: flex;
  gap: 18px;
  margin-top: 14px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-set-programs > footer > :hover {
  color: var(--fg);
}

@media (max-width: 639.98px) {
  .p-set-programs__form {
    padding-left: 16px;
  }
}
</style>
