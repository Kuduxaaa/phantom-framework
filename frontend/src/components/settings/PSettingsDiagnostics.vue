<script setup lang="ts">
/**
 * Diagnostics of the running workstation: the overall state on top, what
 * is wrong under it, and, folded, every component as the backend read it
 * just now (database and its
 * migrations, file storage, disk space, scan workers, background tasks,
 * the proxy), with the facts behind each. Check again re-reads them;
 * Copy report puts the whole report on the clipboard for a bug report.
 * Nothing is cached or inferred here.
 */

import { computed, onMounted } from 'vue'
import { storeToRefs } from 'pinia'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PFold from '@/components/molecules/PFold.vue'
import type { DiagnosticCheck } from '@/api/types'
import { t } from '@/i18n'
import { useDiagnosticsStore } from '@/stores/diagnostics'
import { useUiStore } from '@/stores/ui'
import { factText } from '@/utils/diagnostics'

const ui = useUiStore()
const diagnostics = useDiagnosticsStore()
const { report, loading, error: failed } = storeToRefs(diagnostics)
const load = diagnostics.load

const problems = computed<DiagnosticCheck[]>(() => (report.value?.checks ?? []).filter((check) => check.state === 'warn' || check.state === 'fail'))
const summary = computed<string>(() => (report.value ? t(`settings.diagnostics.state.${report.value.state}`) : ''))

async function copy(): Promise<void> {
  if (!report.value) {
    return
  }

  try {
    await navigator.clipboard.writeText(JSON.stringify(report.value, null, 2))
    ui.notify(t('settings.diagnostics.copied'))
  } catch (failure) {
    ui.fail(failure)
  }
}

function facts(check: DiagnosticCheck): string[] {
  return Object.entries(check.facts).map(([key, value]) => factText(key, value)).filter((line): line is string => line !== null)
}

onMounted(load)
</script>

<template>
  <section class="p-diag" :aria-busy="loading">
    <header class="p-diag__head" :class="report ? `is-${report.state}` : ''">
      <div class="p-diag__summary" role="status">
        <span class="p-diag__dot" aria-hidden="true" />
        <strong>{{ report ? summary : loading ? t('settings.diagnostics.checking') : t('settings.diagnostics.unknown') }}</strong>
        <span v-if="report" class="p-diag__runtime">Phantom {{ report.version }} · Python {{ report.python }} · {{ report.platform }}</span>
      </div>

      <div class="p-diag__actions">
        <PButton variant="secondary" size="sm" :disabled="!report" @click="copy">
          <template #icon><PIcon name="copy" :size="12" /></template>
          {{ t('settings.diagnostics.copy') }}
        </PButton>
        <PButton variant="secondary" size="sm" :disabled="loading" @click="load">
          <template #icon><PIcon name="refresh" :size="12" /></template>
          {{ loading ? t('settings.diagnostics.checking') : t('settings.diagnostics.again') }}
        </PButton>
      </div>
    </header>

    <p v-if="failed" class="p-diag__error" role="alert">{{ t('settings.diagnostics.failed', { reason: failed }) }}</p>

    <ul v-if="problems.length" class="p-diag__list">
      <li v-for="check in problems" :key="check.id" class="p-diag__row" :class="`is-${check.state}`">
        <span class="p-diag__dot" aria-hidden="true" />
        <div class="p-diag__main">
          <div class="p-diag__title">
            <strong>{{ t(`settings.diagnostics.checks.${check.id}`) }}</strong>
            <span class="p-diag__badge">{{ t(`settings.diagnostics.badge.${check.state}`) }}</span>
          </div>
          <p>{{ check.detail }}</p>
          <p v-if="facts(check).length" class="p-diag__facts">{{ facts(check).join(' · ') }}</p>
        </div>
      </li>
    </ul>

    <PFold v-if="report" :title="t('settings.diagnostics.all')" :note="t('settings.diagnostics.passed', { ok: report.checks.length - problems.length, total: report.checks.length })">
      <ul class="p-diag__list">
        <li v-for="check in report.checks" :key="check.id" class="p-diag__row" :class="`is-${check.state}`">
          <span class="p-diag__dot" aria-hidden="true" />
          <div class="p-diag__main">
            <div class="p-diag__title">
              <strong>{{ t(`settings.diagnostics.checks.${check.id}`) }}</strong>
              <span class="p-diag__badge">{{ t(`settings.diagnostics.badge.${check.state}`) }}</span>
            </div>
            <p>{{ check.detail }}</p>
            <p v-if="facts(check).length" class="p-diag__facts">{{ facts(check).join(' · ') }}</p>
          </div>
        </li>
      </ul>
    </PFold>
  </section>
</template>

<style scoped src="./settings-diagnostics.css"></style>
