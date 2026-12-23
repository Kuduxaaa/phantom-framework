<script setup lang="ts">
/**
 * The target step: the domain to test (`PVaultFormFields`), with
 * the scope rules folded away until asked for, or, on an empty
 * workstation, sample research to look around in. Once saved the
 * step shows it instead of the form; the footer creates it or skips.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PVaultFormFields from '@/components/molecules/PVaultFormFields.vue'
import type { Vault } from '@/types'
import type { VaultForm } from '@/composables/useVaultForm'
import { t } from '@/i18n'

interface Props {
  form:    VaultForm
  created: Vault | null
  sample:  boolean
}

defineProps<Props>()

const emit = defineEmits<{ sample: [] }>()

const scope = ref<boolean>(false)
</script>

<template>
  <div v-if="created" class="p-welcome-vault__made" role="status">
    <span class="p-welcome-vault__icon"><PIcon name="target" :size="16" /></span>
    <div>
      <strong>{{ t('welcome.vault.created', { name: created.name }) }}</strong>
      <span class="p-welcome-vault__domain">{{ created.target_domain }}</span>
      <span>{{ t('welcome.vault.createdText') }}</span>
    </div>
  </div>

  <div v-else class="p-welcome-vault">
    <PVaultFormFields :form="form" :scope="scope" />

    <button type="button" class="p-welcome-vault__toggle" :aria-expanded="scope" @click="scope = !scope">
      <PIcon :name="scope ? 'chevron-down' : 'chevron-right'" :size="14" />
      {{ scope ? t('welcome.vault.scopeHide') : t('welcome.vault.scopeShow') }}
    </button>
    <p v-if="!scope" class="p-welcome-vault__hint">{{ t('welcome.vault.scopeHint') }}</p>

    <p v-if="sample" class="p-welcome-vault__sample">
      {{ t('welcome.vault.sample') }}
      <button type="button" @click="emit('sample')">{{ t('welcome.vault.sampleAction') }}</button>
    </p>
  </div>
</template>

<style scoped>
.p-welcome-vault {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.p-welcome-vault__toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  align-self: flex-start;
  height: 30px;
  padding: 0 10px 0 6px;
  margin-top: 4px;
  border-radius: var(--r-1);
  font-size: var(--t-base);
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease);
}

.p-welcome-vault__toggle:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-welcome-vault__hint {
  margin: -10px 0 0;
  padding-left: 26px;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-welcome-vault__sample {
  margin: 4px 0 0;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-welcome-vault__sample button {
  font-weight: 500;
  color: var(--fg);
  text-decoration: underline;
  text-decoration-color: var(--line-strong);
  text-underline-offset: 3px;
}

.p-welcome-vault__made {
  display: flex;
  gap: 14px;
  padding: 18px 20px;
  border-radius: var(--r-3);
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-welcome-vault__made div {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.p-welcome-vault__made strong {
  font-size: var(--t-lg);
  font-weight: 500;
  color: var(--fg);
}

.p-welcome-vault__made span {
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
}

.p-welcome-vault__made .p-welcome-vault__domain {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-welcome-vault__icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  width: 32px;
  height: 32px;
  border-radius: var(--r-2);
  background: var(--accent-soft);
  color: var(--fg);
}
</style>
