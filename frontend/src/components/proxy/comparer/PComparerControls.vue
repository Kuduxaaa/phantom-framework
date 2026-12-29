<script setup lang="ts">
/**
 * Comparer options row.
 *
 * Picks requests or responses, toggles body-only, JSON formatting,
 * whitespace and folding, chooses headers to leave out, and reveals
 * masked credentials. Formatting, whitespace and folding do not apply to
 * the bytes view and are disabled there. The options are bound with
 * `v-model`; the default slot holds the diff summary at the end of the
 * row.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import type { ComparerPart, HeaderChoice } from '@/utils/comparer'

interface Props {
  choices:       HeaderChoice[]
  ignoredSet:    Set<string>
  hiddenHeaders: number
  bytes?:        boolean
}

withDefaults(defineProps<Props>(), { bytes: false })

const emit = defineEmits<{
  toggleHeader: [name: string]
  resetHeaders: []
  clearHeaders: []
}>()

const part = defineModel<ComparerPart>('part', { required: true })
const bodyOnly = defineModel<boolean>('bodyOnly', { required: true })
const pretty = defineModel<boolean>('pretty', { required: true })
const ignoreWhitespace = defineModel<boolean>('ignoreWhitespace', { required: true })
const collapse = defineModel<boolean>('collapse', { required: true })
const reveal = defineModel<boolean>('reveal', { required: true })
</script>

<template>
  <div class="p-compare__controls">
    <div class="p-compare__segments" role="tablist" aria-label="Part to compare">
      <button type="button" role="tab" :aria-selected="part === 'request'" :class="{ 'is-active': part === 'request' }" @click="part = 'request'">Requests</button>
      <button type="button" role="tab" :aria-selected="part === 'response'" :class="{ 'is-active': part === 'response' }" @click="part = 'response'">Responses</button>
    </div>

    <button type="button" class="p-compare__toggle" :class="{ 'is-on': bodyOnly }" :aria-pressed="bodyOnly" @click="bodyOnly = !bodyOnly">Body only</button>
    <button type="button" class="p-compare__toggle" :class="{ 'is-on': pretty }" :aria-pressed="pretty" :disabled="bytes" @click="pretty = !pretty">Format body</button>
    <button type="button" class="p-compare__toggle" :class="{ 'is-on': ignoreWhitespace }" :aria-pressed="ignoreWhitespace" :disabled="bytes" @click="ignoreWhitespace = !ignoreWhitespace">Ignore whitespace</button>
    <button type="button" class="p-compare__toggle" :class="{ 'is-on': collapse }" :aria-pressed="collapse" :disabled="bytes" @click="collapse = !collapse">Fold unchanged</button>

    <DropdownMenu>
      <DropdownMenuTrigger as-child>
        <button type="button" class="p-compare__toggle" :class="{ 'is-on': hiddenHeaders }" :disabled="bodyOnly">
          Ignore headers
          <span v-if="hiddenHeaders" class="p-compare__badge">{{ hiddenHeaders }}</span>
        </button>
      </DropdownMenuTrigger>

      <DropdownMenuContent align="start" class="max-h-80 w-64">
        <DropdownMenuLabel class="p-compare__menu-label">Leave out of the diff</DropdownMenuLabel>

        <DropdownMenuCheckboxItem
          v-for="choice in choices"
          :key="choice.name"
          :model-value="ignoredSet.has(choice.name)"
          @select.prevent="emit('toggleHeader', choice.name)"
        >
          <span class="font-mono text-xs">{{ choice.name }}</span>
          <span v-if="choice.differs" class="p-compare__differs">differs</span>
        </DropdownMenuCheckboxItem>

        <DropdownMenuSeparator class="bg-hair" />
        <DropdownMenuItem @select="emit('resetHeaders')">Reset to defaults</DropdownMenuItem>
        <DropdownMenuItem @select="emit('clearHeaders')">Ignore none</DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>

    <button
      type="button"
      class="p-compare__toggle"
      :class="{ 'is-warn': reveal }"
      :aria-pressed="reveal"
      :title="reveal ? 'Hide credentials again' : 'Show masked credentials'"
      @click="reveal = !reveal"
    >
      <PIcon name="eye" :size="12" />
      {{ reveal ? 'Secrets shown' : 'Secrets hidden' }}
    </button>

    <span class="p-compare__spacer" />

    <slot />
  </div>
</template>

<style scoped>
.p-compare__controls {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.p-compare__segments {
  display: flex;
  gap: 2px;
  padding: 3px;
  margin-right: 4px;
  border-radius: var(--r-3);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-compare__segments button {
  height: 26px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    color var(--dur-fast) var(--ease),
    background-color var(--dur) var(--ease);
}

.p-compare__segments button.is-active {
  color: var(--fg);
  background: var(--surface-3);
  box-shadow: 0 0 0 1px var(--line-strong);
}

.p-compare__toggle {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
  color: var(--fg-subtle);
  transition:
    background-color var(--dur) var(--ease),
    color var(--dur) var(--ease);
}

.p-compare__toggle:hover:not(:disabled) {
  color: var(--fg-muted);
}

.p-compare__toggle:disabled {
  opacity: 0.5;
}

.p-compare__toggle.is-on {
  background: var(--active);
  color: var(--fg);
}

.p-compare__toggle.is-warn {
  background: var(--warn-bg);
  box-shadow: none;
  color: var(--warn);
}

.p-compare__badge {
  min-width: 18px;
  height: 18px;
  padding: 0 5px;
  border-radius: var(--r-3);
  background: var(--fill-4);
  font-size: var(--t-xs);
  display: inline-flex;
  align-items: center;
  justify-content: center;
}

.p-compare__menu-label {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-compare__differs {
  margin-left: auto;
  font-size: var(--t-xs);
  color: var(--warn);
}

.p-compare__spacer {
  flex: 1;
}
</style>
