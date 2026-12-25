<script setup lang="ts">
/**
 * "New scan" panel: the address, how deep to go, and start.
 *
 * A profile (Full, Standard, Quick) sets how thorough it is. A scan that
 * researches needs its model, chosen in the open. More options has the
 * stages, the signatures and the limits; Extra headers stand on their own. The first scan with a
 * model says what its provider will see, and starting is the agreement.
 * Backend refusals (an out-of-scope start URL, for instance) are shown
 * inline. Two-way bound via `v-model:open`.
 */
import { ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import PComposer from './PComposer.vue'
import PFormField from '../atoms/PFormField.vue'
import PInput from '../atoms/PInput.vue'
import PSelect from '../atoms/PSelect.vue'
import PTextarea from '../atoms/PTextarea.vue'
import PToggle from '../atoms/PToggle.vue'
import PFilterChip from '../atoms/PFilterChip.vue'
import PIcon from '../atoms/PIcon.vue'
import PButton from '../atoms/PButton.vue'
import { useNewScanForm } from '@/composables/useNewScanForm'
import { useWorkspaceStore } from '@/stores/workspace'
import { t, tn } from '@/i18n'
import { toggle } from '@/utils/scanForm'
import { SCAN_PROFILES } from '@/utils/scanProfiles'

interface Props {
  open: boolean
  targetId?: number
  url?: string
  engines?: string[]
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean] }>()

function close(): void {
  emit('update:open', false)
}

const {
  SEVERITIES,
  url,
  selectedEngines,
  severities,
  tags,
  depth,
  maxPages,
  wrongAddress,
  wrongNumbers,
  rate,
  wrongRate,
  concurrency,
  followRedirects,
  recordHistory,
  access,
  requests,
  minutes,
  tokens,
  unattended,
  research,
  researches,
  asksToShare,
  headerCount,
  runScripts,
  profile,
  useProfile,
  headers,
  environment,
  environmentOptions,
  account,
  accountOptions,
  noAccounts,
  goAddAccounts,
  error,
  submitting,
  available,
  canSubmit,
  submit,
} = useNewScanForm(props, close)

const { choice, loading, models, provider } = research

const workspace = useWorkspaceStore()
const refusal = ref<HTMLElement | null>(null)

watch(refusal, (shown) => shown?.scrollIntoView({ block: 'nearest' }))

const STEPS = { full: 3, standard: 2, quick: 1 } as const

watch([researches, loading], () => {
  if (props.open && researches.value && !loading.value) {
    research.discover()
  }
})
</script>

<template>
  <PComposer
    :open="open"
    size="wide"
    :title="t('scans.create.title')"
    :description="t('scans.create.description')"
    @update:open="(v: boolean) => emit('update:open', v)"
  >
    <PFormField :label="t('scans.create.address')" :hint="t(workspace.current?.scope_enabled ? 'scans.create.addressScoped' : 'scans.create.addressHint')" :problem="wrongAddress ? t('scans.create.addressWrong', { address: url.trim() }) : undefined">
      <label class="p-new-scan__address">
        <PIcon name="globe" :size="17" />
        <input v-model="url" type="url" inputmode="url" spellcheck="false" autocomplete="off" autofocus :aria-label="t('scans.create.address')" placeholder="https://example.com" @keydown.enter.prevent="submit">
      </label>
    </PFormField>

    <div class="p-new-scan__depth">
      <h3 id="p-new-scan-depth">{{ t('scans.create.depth') }}</h3>
      <div class="p-new-scan__profiles" role="radiogroup" aria-labelledby="p-new-scan-depth">
        <button v-for="item in SCAN_PROFILES" :key="item.id" type="button" role="radio" :aria-checked="profile === item.id" @click="useProfile(item.id)">
          <span class="p-new-scan__name">
            <strong>{{ t(`scans.profile.${item.id}`) }}</strong>
            <span class="p-new-scan__bars" aria-hidden="true"><i v-for="step in 3" :key="step" :class="{ 'is-on': step <= STEPS[item.id] }" /></span>
          </span>
          <span class="p-new-scan__text">{{ t(`scans.profile.${item.id}Text`) }}</span>
          <small>{{ tn('scans.create.pages', Number(item.maxPages)) }}</small>
        </button>
      </div>
      <p v-if="!profile">{{ t('scans.create.own') }}</p>
    </div>

    <PFormField :label="t('scans.create.rate')" :hint="t('scans.create.rateHint')" :problem="wrongRate ? t('scans.create.rateWrong') : undefined">
      <PInput v-model="rate" class="p-new-scan__rate" inputmode="numeric" :placeholder="t('scans.create.noRate')" mono />
    </PFormField>

    <PFormField v-if="researches && !loading" :label="t('scans.more.model')" :hint="models.length ? t('scans.more.modelHint') : t('scans.more.needsModel')">
      <PSelect v-if="models.length" v-model="choice" :options="models" />
      <RouterLink v-else class="p-new-scan__link" :to="{ path: '/settings', query: { section: 'ai', new: 'standard' } }" @click="close">{{ t('scans.more.connect') }}</RouterLink>
    </PFormField>

    <div v-if="accountOptions.length > 1 || environmentOptions.length > 1" class="p-composer-row">
      <PFormField v-if="accountOptions.length > 1" :label="t('scans.create.signIn')" :hint="environment ? t('scans.create.signInRemote') : t('scans.create.signInHint')">
        <PSelect v-model="account" :options="accountOptions" :disabled="Boolean(environment)" />
      </PFormField>

      <PFormField v-if="environmentOptions.length > 1" :label="t('scans.create.where')" :hint="t('scans.create.whereHint')">
        <PSelect v-model="environment" :options="environmentOptions" />
      </PFormField>
    </div>

    <div class="p-new-scan__folds">
      <details>
        <summary><PIcon name="chevron-right" :size="14" />{{ t('scans.more.title') }}</summary>

        <div>
          <div v-if="researches && choice" class="p-new-scan__grid">
            <PFormField :label="t('scans.more.requests')" :problem="wrongNumbers.requests"><PInput v-model="requests" type="number" mono /></PFormField>
            <PFormField :label="t('scans.more.minutes')" :problem="wrongNumbers.minutes"><PInput v-model="minutes" type="number" mono /></PFormField>
            <PFormField :label="t('scans.more.tokens')" :problem="wrongNumbers.tokens"><PInput v-model="tokens" type="number" mono /></PFormField>
          </div>

          <label v-if="researches && choice" class="p-new-scan__unattended">
            <PToggle v-model="unattended" :aria-label="t('scans.more.unattended')" />
            <span>{{ t('scans.more.unattended') }}<small>{{ t('scans.more.unattendedHint') }}</small></span>
          </label>

          <PFormField :label="t('scans.more.engines')">
            <div class="p-new-scan__chips">
              <PFilterChip
                v-for="engine in available"
                :key="engine.name"
                :active="selectedEngines.includes(engine.name)"
                :title="engine.description"
                @click="selectedEngines = toggle(selectedEngines, engine.name)"
              >{{ engine.title }}</PFilterChip>
              <span v-if="!available.length" class="p-new-scan__muted">{{ t('scans.more.noEngines') }}</span>
            </div>
          </PFormField>

          <PFormField :label="t('scans.more.severities')" :hint="t('scans.more.severitiesHint')">
            <div class="p-new-scan__chips">
              <PFilterChip v-for="sev in SEVERITIES" :key="sev" :active="severities.includes(sev)" @click="severities = toggle(severities, sev)">{{ sev }}</PFilterChip>
            </div>
          </PFormField>

          <PFormField :label="t('scans.more.tags')" :hint="t('scans.more.tagsHint')">
            <PInput v-model="tags" placeholder="sqli, xss" mono />
          </PFormField>

          <div class="p-new-scan__grid">
            <PFormField :label="t('scans.more.crawlDepth')" :problem="wrongNumbers.depth"><PInput v-model="depth" type="number" mono /></PFormField>
            <PFormField :label="t('scans.more.maxPages')" :problem="wrongNumbers.maxPages"><PInput v-model="maxPages" type="number" mono /></PFormField>
            <PFormField :label="t('scans.more.concurrency')" :problem="wrongNumbers.concurrency"><PInput v-model="concurrency" type="number" mono /></PFormField>
          </div>

          <div class="p-new-scan__toggles">
            <label><PToggle v-model="runScripts" :aria-label="t('scans.more.scripts')" /><span>{{ t('scans.more.scripts') }}</span></label>
            <label><PToggle v-model="access" :aria-label="t('scans.more.access')" /><span>{{ t('scans.more.access') }}</span></label>
            <p v-if="noAccounts">{{ t('scans.more.noAccounts') }} <button type="button" class="p-new-scan__link" @click="goAddAccounts">{{ t('scans.more.addAccount') }}</button></p>
            <label><PToggle v-model="followRedirects" :aria-label="t('scans.more.redirects')" /><span>{{ t('scans.more.redirects') }}</span></label>
            <label><PToggle v-model="recordHistory" :aria-label="t('scans.more.history')" /><span>{{ t('scans.more.history') }}</span></label>
          </div>
        </div>
      </details>

      <details>
        <summary>
          <PIcon name="chevron-right" :size="14" />{{ t('scans.headers.title') }}
          <small>{{ headerCount ? tn('scans.headers.count', headerCount) : t('scans.headers.optional') }}</small>
        </summary>

        <div>
          <PTextarea v-model="headers" :rows="3" mono placeholder="Authorization: Bearer …" :aria-label="t('scans.headers.title')" />
          <p class="p-new-scan__note">{{ t('scans.headers.hint') }}</p>
        </div>
      </details>
    </div>

    <p v-if="error" ref="refusal" class="p-new-scan__error" role="alert">{{ error }}</p>

    <template #footer>
      <p v-if="asksToShare && provider" class="p-new-scan__share">
        {{ t('scans.share.text', { provider: provider.display_name }) }}
      </p>
      <PButton variant="ghost" size="md" @click="close">{{ t('scans.create.cancel') }}</PButton>
      <PButton variant="accent" size="md" :disabled="!canSubmit" @click="submit">
        {{ submitting ? t('scans.create.starting') : asksToShare ? t('scans.create.agree') : t('scans.create.start') }}
      </PButton>
    </template>
  </PComposer>
</template>

<style scoped src="./new-scan.css"></style>
