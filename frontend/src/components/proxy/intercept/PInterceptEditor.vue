<script setup lang="ts">
/**
 * Editor for the selected held item: its direction and URL, whether the
 * draft is edited or broken, Drop and Forward, a note when the body cannot
 * be edited, and the shared message editor bound to the draft. Shows a
 * skeleton while the item loads.
 */

import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMessageView from '@/components/proxy/message/PMessageView.vue'
import PInterceptDirection from './PInterceptDirection.vue'
import type { InterceptEdit, InterceptItemDetail } from '@/api/types'
import { bodyInEditor } from '@/stores/intercept'
import { formatBytes } from '@/utils/format'
import { maskUrl } from '@/utils/secrets'

interface Props {
  detail: InterceptItemDetail | null
  check:  { edit: InterceptEdit | null; error: string | null }
  busy:   boolean
}

defineProps<Props>()

const emit = defineEmits<{
  forward: []
  drop:    []
}>()

const draft = defineModel<string>({ required: true })
</script>

<template>
  <section class="p-intercept__editor">
    <div v-if="!detail" class="p-intercept__loading" role="status" aria-busy="true" aria-label="Loading">
      <div v-for="line in 8" :key="line" class="phantom-skeleton" :style="{ width: `${90 - line * 7}%` }" aria-hidden="true" />
    </div>

    <template v-else>
      <header class="p-intercept__head">
        <div class="p-intercept__title">
          <PInterceptDirection :direction="detail.direction" />
          <span class="p-intercept__url">{{ maskUrl(detail.url) }}</span>
        </div>

        <div class="p-intercept__actions">
          <span v-if="check.error" class="p-intercept__error">{{ check.error }}</span>
          <span v-else-if="check.edit" class="p-intercept__edited">Edited</span>

          <PButton variant="ghost" :disabled="busy" @click="emit('drop')">
            Drop <kbd>Ctrl ⌫</kbd>
          </PButton>
          <PButton variant="accent" :disabled="busy || Boolean(check.error)" @click="emit('forward')">
            <template #icon><PIcon name="arrow-right" :size="12" /></template>
            Forward <kbd>Ctrl ↵</kbd>
          </PButton>
        </div>
      </header>

      <p v-if="!bodyInEditor(detail) && detail.body_size" class="p-intercept__note">
        The {{ formatBytes(detail.body_size) }} body is
        {{ detail.body_editable ? 'binary' : 'larger than the capture limit' }} and is forwarded unchanged;
        the start line and headers can still be edited.
      </p>

      <div class="p-intercept__card">
        <PMessageView v-model="draft" editable :label="detail.direction === 'request' ? 'Edit request' : 'Edit response'" />
      </div>
    </template>
  </section>
</template>

<style scoped>
.p-intercept__editor {
  flex: 1;
  min-width: 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-intercept__head {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px 12px 16px;
}

.p-intercept__title {
  flex: 1;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 10px;
}

.p-intercept__url {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg-muted);
}

.p-intercept__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-intercept__actions kbd {
  margin-left: 4px;
  padding: 1px 5px;
  border-radius: var(--r-1);
  background: var(--fill-3);
  font-family: var(--font-sans);
  font-size: var(--t-xs);
}

.p-intercept__edited {
  padding: 2px 8px;
  border-radius: var(--r-2);
  background: var(--warn-bg);
  font-size: var(--t-sm);
  color: var(--warn);
}

.p-intercept__error {
  max-width: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-sm);
  color: var(--err);
}

.p-intercept__note {
  margin: 0 14px 10px 16px;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-intercept__card {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
  margin: 0 12px 12px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-intercept__loading {
  display: grid;
  gap: 10px;
  padding: 20px 16px;
}

.p-intercept__loading > * {
  height: 12px;
}

@media (max-width: 639.98px) {
  .p-intercept__head {
    flex-wrap: wrap;
    padding: 10px 12px;
  }
}
</style>
