<script setup lang="ts">
/**
 * Cleanup of the active workspace with the limits being edited: a preview
 * (dry run) of what would be deleted, then "Clean up now" with an
 * in-place confirmation. The preview and the real run match exactly;
 * annotated flows are kept unless included.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import type { PruneResult, RetentionPolicy } from '@/api/captureTypes'
import { useCaptureStore } from '@/stores/capture'
import { useUiStore } from '@/stores/ui'
import { flowCount, formatSize, hasLimit } from '@/utils/captureLimits'

interface Props {
  policy:  RetentionPolicy
  invalid: boolean
}

const props = defineProps<Props>()

const capture = useCaptureStore()
const ui = useUiStore()

const preview = ref<PruneResult | null>(null)
const busy = ref<boolean>(false)
const confirming = ref<boolean>(false)

const usable = computed<boolean>(() => hasLimit(props.policy) && !props.invalid)
const reasons = computed(() => Object.entries(preview.value?.by_reason ?? {}).filter(([, count]) => count > 0))

const REASONS: Record<string, string> = { age: 'too old', count: 'over the flow limit', bytes: 'over the size limit' }

watch(() => JSON.stringify(props.policy), () => {
  preview.value = null
  confirming.value = false
})

async function runPreview(): Promise<void> {
  busy.value = true
  preview.value = await capture.prune(true, props.policy)
  busy.value = false
}

async function runCleanup(): Promise<void> {
  busy.value = true

  const result = await capture.prune(false, props.policy)

  busy.value = false
  confirming.value = false
  preview.value = null

  if (result) {
    ui.notify(result.deleted ? `Deleted ${flowCount(result.deleted)} · ${formatSize(result.bytes)} freed` : 'Nothing to clean up')
  }
}
</script>

<template>
  <div class="p-cleanup">
    <div class="p-cleanup__bar">
      <span class="p-cleanup__hint">{{ usable ? 'Applies the limits above now.' : 'Turn on a limit to preview a cleanup.' }}</span>
      <PButton variant="ghost" :disabled="!usable || busy" @click="runPreview">Preview cleanup</PButton>
    </div>

    <Transition name="p-cleanup__reveal">
      <div v-if="preview" class="p-cleanup__result">
        <p v-if="!preview.deleted">Nothing would be deleted. {{ flowCount(preview.remaining_flows) }} stay.</p>

        <template v-else>
          <p>
            <b>{{ flowCount(preview.deleted) }}</b> ({{ formatSize(preview.bytes) }}) would be deleted:
            <span v-for="[reason, count] in reasons" :key="reason" class="p-cleanup__reason">{{ count.toLocaleString() }} {{ REASONS[reason] ?? reason }}</span>
          </p>
          <p class="p-cleanup__muted">
            {{ flowCount(preview.remaining_flows) }} ({{ formatSize(preview.remaining_bytes) }}) stay<template v-if="preview.annotated_kept">,
              including {{ preview.annotated_kept.toLocaleString() }} annotated</template>.
          </p>

          <div class="p-cleanup__actions">
            <template v-if="confirming">
              <span class="p-cleanup__warn">Deleted flows and their notes cannot be restored.</span>
              <PButton variant="ghost" :disabled="busy" @click="confirming = false">Cancel</PButton>
              <button type="button" class="p-cleanup__danger" :disabled="busy" @click="runCleanup">Delete {{ flowCount(preview.deleted) }}</button>
            </template>
            <PButton v-else variant="secondary" :disabled="busy" @click="confirming = true">Clean up now</PButton>
          </div>
        </template>
      </div>
    </Transition>
  </div>
</template>

<style scoped>
.p-cleanup {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-cleanup__bar {
  display: flex;
  align-items: center;
  gap: 12px;
}

.p-cleanup__hint {
  flex: 1;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-cleanup__result {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 12px 14px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
}

.p-cleanup__result p {
  margin: 0;
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--fg-muted);
}

.p-cleanup__result b {
  font-family: var(--font-mono);
  font-weight: 500;
  color: var(--fg);
}

.p-cleanup__reason + .p-cleanup__reason::before {
  content: ' · ';
}

.p-cleanup__muted {
  color: var(--fg-faint) !important;
}

.p-cleanup__actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  margin-top: 4px;
}

.p-cleanup__warn {
  margin-right: auto;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-cleanup__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
}

.p-cleanup__reveal-enter-active,
.p-cleanup__reveal-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-cleanup__reveal-enter-from,
.p-cleanup__reveal-leave-to {
  opacity: 0;
  transform: translateY(-4px);
}
</style>
