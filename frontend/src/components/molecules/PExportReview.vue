<script setup lang="ts">
/**
 * Review before an export (findings, HAR): how many of the selected
 * items carry credentials, of which kinds and in which parts, and which
 * items they are, then what the export does with them. A masked export
 * masks them; an export as recorded (when the policy allows it) names
 * how many credentials leave the machine and asks for that explicitly.
 * Nothing is exported until you choose.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PComposer from '@/components/organisms/PComposer.vue'
import type { ExportReview } from '@/api/types'
import { useUiStore } from '@/stores/ui'

interface Props {
  open:        boolean
  description: string
  reveal:      boolean
  noun:        [string, string]
  load:        () => Promise<ExportReview>
}

const props = defineProps<Props>()

const emit = defineEmits<{ 'update:open': [value: boolean]; confirm: [] }>()

const ui = useUiStore()

const review = ref<ExportReview | null>(null)
const acknowledged = ref<boolean>(false)

const total = computed<number>(() => Object.values(review.value?.by_kind ?? {}).reduce((sum, count) => sum + count, 0))
const kinds = computed(() => Object.entries(review.value?.by_kind ?? {}).sort((a, b) => b[1] - a[1]))
const ready = computed<boolean>(() => review.value !== null && (!props.reveal || !total.value || acknowledged.value))
const partial = computed<boolean>(() => Boolean(review.value?.checked !== null && review.value?.checked !== undefined && review.value.checked < review.value.findings))

watch(() => props.open, async (open) => {
  acknowledged.value = false
  review.value = null

  if (!open) return

  try {
    review.value = await props.load()
  } catch (failure) {
    ui.fail(failure)
  }
}, { immediate: true })

function noun(count: number): string {
  return count === 1 ? props.noun[0] : props.noun[1]
}

function confirm(): void {
  emit('confirm')
  emit('update:open', false)
}
</script>

<template>
  <PComposer :open="open" title="Review export" :description="description" @update:open="(value) => emit('update:open', value)">
    <div v-if="review" class="p-export-review">
      <p class="p-export-review__lead">
        <strong>{{ review.findings.toLocaleString() }} {{ noun(review.findings) }}</strong>
        <template v-if="review.with_secrets">, {{ review.with_secrets }} with {{ total }} {{ total === 1 ? 'credential' : 'credentials' }}.</template>
        <template v-else>, no credentials found.</template>
      </p>

      <p v-if="partial" class="p-export-review__note">The first {{ review.checked?.toLocaleString() }} were read; the rest are exported under the same policy.</p>

      <template v-if="review.with_secrets">
        <ul class="p-export-review__kinds">
          <li v-for="[kind, count] in kinds" :key="kind"><code>{{ kind }}</code> × {{ count }}</li>
        </ul>

        <ul class="p-export-review__items" :aria-label="`${noun(2)} with credentials`">
          <li v-for="item in review.items" :key="item.id">#{{ item.id }} · {{ item.title }} <small>in {{ item.fields.join(', ').replace(/_/g, ' ') }}</small></li>
        </ul>

        <p v-if="!reveal" class="p-export-review__note">They are masked in the export, as the export policy says.</p>
        <label v-else class="p-export-review__ack">
          <input v-model="acknowledged" type="checkbox" />
          Export these {{ total }} credentials unmasked. Anyone with the file can use them.
        </label>
      </template>

      <footer>
        <PButton variant="ghost" size="sm" @click="emit('update:open', false)">Cancel</PButton>
        <PButton variant="accent" size="sm" :disabled="!ready" @click="confirm">{{ reveal ? 'Export as recorded' : 'Export masked' }}</PButton>
      </footer>
    </div>
    <p v-else class="p-export-review__note">Checking what the export would carry…</p>
  </PComposer>
</template>

<style scoped>
.p-export-review {
  display: flex;
  flex-direction: column;
  gap: 12px;
  font-size: var(--t-base);
}

.p-export-review__lead {
  margin: 0;
}

.p-export-review__kinds,
.p-export-review__items {
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-export-review__kinds {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}

.p-export-review__kinds li {
  padding: 2px 8px;
  border-radius: var(--r-1);
  background: var(--bg-sunken);
  font-size: var(--t-sm);
}

.p-export-review__kinds code {
  font-family: var(--font-mono);
}

.p-export-review__items {
  max-height: 220px;
  overflow: auto;
  font-size: var(--t-base);
}

.p-export-review__items li {
  padding: 4px 0;
  border-bottom: 1px solid var(--line);
}

.p-export-review__items small {
  color: var(--fg-faint);
}

.p-export-review__note {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-export-review__ack {
  display: flex;
  gap: 8px;
  font-size: var(--t-base);
  color: var(--err);
}

.p-export-review footer {
  display: flex;
  justify-content: flex-end;
  gap: 8px;
}
</style>
