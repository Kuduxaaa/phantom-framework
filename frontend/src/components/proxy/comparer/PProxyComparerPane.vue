<script setup lang="ts">
/**
 * Comparer: a diff of two captured exchanges, kept with the workspace.
 *
 * Flows are picked from history (right click → Compare), Repeater sends
 * and Intruder results; the working comparison is restored on reload and
 * can be saved under a name. Requests or responses are compared as full
 * messages or bodies only, in three views: Split (side by side), Unified
 * (one column, `-` / `+` gutters, folded unchanged context) and Bytes
 * (hex and ASCII, differing bytes highlighted). Changed lines are paired
 * and the exact characters that differ are highlighted. Spacing can be
 * ignored, noisy headers left out, and long unchanged stretches fold
 * away. Credentials are masked until revealed, in every view; the diff
 * itself always runs on the original data, so masking never hides or
 * invents a difference.
 *
 * Keys: N / P or F7 / Shift+F7 move to the next / previous change, S
 * swaps A and B.
 */

import { computed, ref } from 'vue'
import { useEventListener } from '@vueuse/core'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PSelectionMenu from '@/components/molecules/PSelectionMenu.vue'
import PAddToPayloads from '@/components/payloads/PAddToPayloads.vue'
import PComparerBytes from './PComparerBytes.vue'
import PComparerControls from './PComparerControls.vue'
import PComparerHeader from './PComparerHeader.vue'
import PComparerRows from './PComparerRows.vue'
import PComparerSlots from './PComparerSlots.vue'
import PComparerSummary from './PComparerSummary.vue'
import PComparerUnified from './PComparerUnified.vue'
import PComparisonPanel from './PComparisonPanel.vue'
import { useComparer } from '@/composables/useComparer'
import { isTyping } from '@/composables/useHistorySelection'

const rows = ref<InstanceType<typeof PComparerRows> | null>(null)
const unifiedList = ref<InstanceType<typeof PComparerUnified> | null>(null)
const byteList = ref<InstanceType<typeof PComparerBytes> | null>(null)
const saving = ref<boolean>(false)
const editing = ref<boolean>(false)

const {
  comparer,
  part,
  view,
  bodyOnly,
  pretty,
  ignoreWhitespace,
  collapse,
  reveal,
  openLines,
  cursor,
  ignoredSet,
  choices,
  hiddenHeaders,
  result,
  bytes,
  identical,
  display,
  unified,
  changes,
  unfold,
  openGap,
  toggleIgnored,
  resetIgnored,
  jump,
} = useComparer((index) => {
  if (view.value === 'bytes') byteList.value?.scrollToRow(index)
  else if (view.value === 'unified') unifiedList.value?.scrollToRow(index)
  else rows.value?.scrollToRow(index)
})

const ready = computed<boolean>(() => Boolean(comparer.left && comparer.right))
const gone = computed<boolean>(() => Boolean(comparer.missing.left || comparer.missing.right))

useEventListener(window, 'keydown', (event: KeyboardEvent) => {
  if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey || isTyping(event.target) || saving.value || editing.value) {
    return
  }

  const key = event.key.toLowerCase()

  if (ready.value && (key === 'n' || key === 'p' || event.key === 'F7')) {
    event.preventDefault()
    void jump(key === 'p' || (event.key === 'F7' && event.shiftKey) ? -1 : 1)
  } else if (key === 's' && !event.shiftKey && (comparer.left || comparer.right)) {
    event.preventDefault()
    comparer.swap()
  }
})
</script>

<template>
  <div class="p-compare">
    <div class="p-compare__bar">
      <PComparerHeader v-model:view="view" @save="saving = true" @edit="editing = true" />

      <PComparerSlots />

      <PComparerControls
        v-model:part="part"
        v-model:body-only="bodyOnly"
        v-model:pretty="pretty"
        v-model:ignore-whitespace="ignoreWhitespace"
        v-model:collapse="collapse"
        v-model:reveal="reveal"
        :choices="choices"
        :ignored-set="ignoredSet"
        :hidden-headers="hiddenHeaders"
        :bytes="view === 'bytes'"
        @toggle-header="toggleIgnored"
        @reset-headers="resetIgnored(true)"
        @clear-headers="resetIgnored(false)"
      >
        <PComparerSummary
          v-if="ready"
          :identical="identical"
          :added="result.added"
          :removed="result.removed"
          :changed="result.changed"
          :changes="changes.length"
          :byte-rows="bytes ? bytes.rows.length : null"
          @jump="jump"
        />
      </PComparerControls>
    </div>

    <div v-if="!ready" class="p-compare__empty">
      <PEmptyTorii
        v-if="gone"
        title="A request is no longer in history"
        hint="It was deleted or pruned. The comparison keeps what it pointed at; pick another request to compare, or clear the side."
      />
      <PEmptyTorii
        v-else
        title="Pick two requests"
        hint="In History, right-click a request and choose Compare, then do the same with a second one. The diff appears here and is kept with your research."
      />
    </div>

    <PComparerBytes v-else-if="view === 'bytes' && bytes" ref="byteList" :a="bytes.a" :b="bytes.b" :cursor="cursor" :reveal="reveal" />

    <PSelectionMenu v-else>
      <PComparerUnified
        v-if="view === 'unified'"
        ref="unifiedList"
        :items="unified"
        :cursor="cursor"
        :reveal="reveal"
        :open-lines="openLines"
        :truncated="result.truncated"
        :hidden-headers="hiddenHeaders"
        @open-gap="openGap"
        @unfold="unfold"
      />

      <PComparerRows
        v-else
        ref="rows"
        :display="display"
        :cursor="cursor"
        :reveal="reveal"
        :open-lines="openLines"
        :truncated="result.truncated"
        :hidden-headers="hiddenHeaders"
        @open-gap="openGap"
        @unfold="unfold"
      />

      <template #actions="{ selection }">
        <PAddToPayloads :text="selection.text" />
      </template>
    </PSelectionMenu>

    <PComparisonPanel v-model:open="saving" />
    <PComparisonPanel v-model:open="editing" :edit="comparer.current" />
  </div>
</template>

<style scoped>
.p-compare {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}

.p-compare__bar {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px 12px 16px;
  border-bottom: 1px solid var(--line);
}

.p-compare__empty {
  flex: 1;
  display: flex;
}

.p-compare__empty > * {
  flex: 1;
}
</style>
