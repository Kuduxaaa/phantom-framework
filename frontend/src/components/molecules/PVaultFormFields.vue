<script setup lang="ts">
/**
 * What is being tested: the first domain and, when asked for, the scope
 * (in and out, one pattern per line). The first step of the onboarding.
 */
import { Translation as I18nT } from 'vue-i18n'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PTextarea from '../atoms/PTextarea.vue'
import type { VaultForm } from '@/composables/useVaultForm'
import { t } from '@/i18n'
import '../organisms/composer-content.css'

interface Props {
  form:       VaultForm
  autofocus?: boolean
  scope?:     boolean
}

withDefaults(defineProps<Props>(), {
  autofocus: true,
  scope:     true,
})

</script>

<template>
  <section class="p-composer-section">
    <PFormField :label="t('shell.newVault.domain')" :hint="t('shell.newVault.domainHint')">
      <PInput v-model="form.targetDomain.value" placeholder="example.com" mono :autofocus="autofocus" />
    </PFormField>
  </section>

  <section v-if="scope" class="p-composer-section">
    <div class="p-composer-section__head">
      <h3 class="p-composer-section__title">{{ t('shell.newVault.scope') }}</h3>
      <I18nT keypath="shell.newVault.scopeHint" tag="p" class="p-composer-section__hint" scope="global"><template #pattern><code>*.domain</code></template></I18nT>
    </div>

    <div class="p-composer-row">
      <PFormField :label="t('shell.newVault.inScope')">
        <PTextarea v-model="form.scopeIn.value" :rows="5" placeholder="*.example.com&#10;api.example.com" mono />
      </PFormField>

      <PFormField :label="t('shell.newVault.outOfScope')">
        <PTextarea v-model="form.scopeOut.value" :rows="5" placeholder="admin.example.com&#10;status.example.com" mono />
      </PFormField>
    </div>
  </section>

  <div v-if="form.error.value" class="p-vault-fields__error" role="alert">{{ form.error.value }}</div>
</template>

<style scoped>
.p-composer-section__hint code {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-muted);
}

.p-vault-fields__error {
  font-size: var(--t-sm);
  color: var(--err);
  line-height: 1.5;
}
</style>
