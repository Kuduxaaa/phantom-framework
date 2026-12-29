<script setup lang="ts">
/**
 * One grep matcher written as a sentence: flag responses whose status is
 * one of, whose length is within, whose headers or body contain text or
 * a regex, or that took longer than; "not" inverts it.
 */

import PIcon from '@/components/atoms/PIcon.vue'
import type { AttackMatcher } from '@/api/intruderTypes'
import { matcherOfKind, parseStatusList } from '@/utils/intruderMatchers'

interface Props {
  disabled?: boolean
}

withDefaults(defineProps<Props>(), {
  disabled: false,
})

const emit = defineEmits<{ remove: [] }>()

const matcher = defineModel<AttackMatcher>({ required: true })

function patch(change: Record<string, unknown>): void {
  matcher.value = { ...matcher.value, ...change } as AttackMatcher
}

function optionalNumber(value: string): number | null {
  return value.trim() === '' ? null : Math.max(0, Number(value) || 0)
}
</script>

<template>
  <div class="p-rules__rule">
    <div class="p-rules__line">
      <span class="p-matcher__id">{{ matcher.id || 'match' }}</span>
      <button type="button" class="p-rules__not" :class="{ 'is-on': matcher.negate }" :aria-pressed="Boolean(matcher.negate)" :disabled="disabled" @click="patch({ negate: !matcher.negate })">
        not
      </button>
      <select class="p-rules__pick" :value="matcher.kind" :disabled="disabled" aria-label="Matcher kind" @change="matcher = matcherOfKind(($event.target as HTMLSelectElement).value as AttackMatcher['kind'], matcher)">
        <option value="status">status is</option>
        <option value="length">length is</option>
        <option value="text">response contains</option>
        <option value="time">time is above</option>
      </select>

      <input
        v-if="matcher.kind === 'status'"
        class="p-rules__input"
        :value="matcher.values.join(', ')"
        :readonly="disabled"
        placeholder="200, 302"
        aria-label="Status codes"
        @change="patch({ values: parseStatusList(($event.target as HTMLInputElement).value) })"
      />

      <template v-else-if="matcher.kind === 'length'">
        <input class="p-rules__input is-short" :value="matcher.min ?? ''" :readonly="disabled" placeholder="min" inputmode="numeric" aria-label="Minimum length" @change="patch({ min: optionalNumber(($event.target as HTMLInputElement).value) })" />
        <span class="p-rules__word">to</span>
        <input class="p-rules__input is-short" :value="matcher.max ?? ''" :readonly="disabled" placeholder="max" inputmode="numeric" aria-label="Maximum length" @change="patch({ max: optionalNumber(($event.target as HTMLInputElement).value) })" />
        <span class="p-rules__word">bytes</span>
      </template>

      <template v-else-if="matcher.kind === 'text'">
        <select class="p-rules__pick" :value="matcher.mode" :disabled="disabled" aria-label="Match mode" @change="patch({ mode: ($event.target as HTMLSelectElement).value })">
          <option value="literal">text</option>
          <option value="regex">regex</option>
        </select>
        <input class="p-rules__input" :value="matcher.value" :readonly="disabled" spellcheck="false" placeholder="admin" aria-label="Text or regex" @change="patch({ value: ($event.target as HTMLInputElement).value })" />
        <span class="p-rules__word">in</span>
        <select class="p-rules__pick" :value="matcher.part" :disabled="disabled" aria-label="Part" @change="patch({ part: ($event.target as HTMLSelectElement).value })">
          <option value="body">body</option>
          <option value="headers">headers</option>
          <option value="any">anywhere</option>
        </select>
      </template>

      <template v-else>
        <input class="p-rules__input is-short" :value="matcher.above_ms" :readonly="disabled" inputmode="numeric" aria-label="Milliseconds" @change="patch({ above_ms: Math.max(0, Number(($event.target as HTMLInputElement).value) || 0) })" />
        <span class="p-rules__word">ms</span>
      </template>

      <button v-if="!disabled" type="button" class="p-rules__remove" aria-label="Remove matcher" @click="emit('remove')">
        <PIcon name="close" :size="12" />
      </button>
    </div>
  </div>
</template>

<style scoped src="../rules/rule-editor.css"></style>

<style scoped>
.p-matcher__id {
  min-width: 28px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
}

.p-rules__input.is-short {
  width: 80px;
}

</style>
