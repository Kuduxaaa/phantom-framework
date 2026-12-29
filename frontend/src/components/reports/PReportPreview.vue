<script setup lang="ts">
/**
 * The report as its HTML page renders, in the chosen view. The page is
 * shown in a sandboxed frame that allows nothing (no script, no
 * navigation, no same origin), on top of the page's own no-script
 * policy. It renders as written and follows changes to the report;
 * exports apply the redaction policy.
 */

import { onBeforeUnmount, ref, watch } from 'vue'
import { reportsApi } from '@/api/resources'
import type { Report, ReportRender, ReportView } from '@/api/reportTypes'

interface Props {
  report: Report
  view:   ReportView
}

const props = defineProps<Props>()

const rendered = ref<ReportRender | null>(null)
const loading = ref<boolean>(false)
const error = ref<string>('')

let timer: number | undefined
let latest = 0

async function load(): Promise<void> {
  const ticket = ++latest

  loading.value = true

  try {
    const result = await reportsApi.render(props.report.id, 'html', props.view)

    if (ticket === latest) {
      rendered.value = result
      error.value = ''
    }
  } catch (failure) {
    if (ticket === latest) {
      error.value = failure instanceof Error ? failure.message : String(failure)
    }
  } finally {
    if (ticket === latest) {
      loading.value = false
    }
  }
}

watch(() => props.view, () => void load(), { immediate: true })

watch(() => [props.report.updated_at, props.report.sections.map((section) => section.updated_at).join()], () => {
  window.clearTimeout(timer)
  timer = window.setTimeout(() => void load(), 600)
})

onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <section class="p-preview" aria-label="Preview">
    <p v-if="error" class="p-preview__error" role="alert">{{ error }}</p>

    <div class="p-preview__stage" :aria-busy="loading">
      <iframe v-if="rendered" class="p-preview__frame" sandbox="" :srcdoc="rendered.content" title="Report preview" referrerpolicy="no-referrer" />
      <p v-else-if="loading" class="p-preview__wait">Rendering…</p>
    </div>
  </section>
</template>

<style scoped>
.p-preview {
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-preview__error {
  margin: 12px 20px 0;
  font-size: var(--t-base);
  color: var(--err);
}

.p-preview__stage {
  flex: 1;
  min-height: 0;
  display: flex;
  padding: 4px 24px 0;
}

.p-preview__frame {
  flex: 1;
  width: 100%;
  max-width: 920px;
  margin: 0 auto;
  border: 0;
  border-radius: var(--r-4) var(--r-4) 0 0;
  background: #fff;
  box-shadow: 0 0 0 1px var(--edge), var(--shadow-2);
}

@media (max-width: 639.98px) {
  .p-preview__stage {
    padding: 0;
  }

  .p-preview__frame {
    border-radius: 0;
  }
}

.p-preview__wait {
  margin: auto;
  font-size: var(--t-base);
  color: var(--fg-faint);
}
</style>
