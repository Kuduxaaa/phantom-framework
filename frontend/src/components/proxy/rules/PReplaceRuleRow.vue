<script setup lang="ts">
/**
 * One match and replace rule written as a sentence: enabled switch, the
 * direction and part it rewrites, what to find (text or regex) and what
 * to put instead, whether it is limited to the workspace scope, and a note.
 * Edits go straight into the given rule, which belongs to the editor's
 * draft. The row has the rule menu on right-click (`replaceRuleMenu`).
 * Same look as the other rule editors (`rule-editor.css`).
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { ReplaceRule } from '@/api/rewriteTypes'
import { replaceRuleMenu, type ReplaceRuleAction } from '@/utils/menus/replaceRule'

interface Props {
  rule:  ReplaceRule
  index: number
  count: number
}

const props = defineProps<Props>()

const emit = defineEmits<{ action: [action: ReplaceRuleAction] }>()

const adds = computed<boolean>(() => props.rule.part === 'header' && !props.rule.match)

const matchHint = computed<string>(() => {
  if (props.rule.part === 'header') {
    return props.rule.regex ? '^User-Agent: .*$' : 'Leave empty to add a header'
  }

  if (props.rule.part === 'first_line') {
    return props.rule.regex ? '^GET (\\S+)' : '/api/v1/'
  }

  return props.rule.regex ? '"role":\\s*"\\w+"' : 'text in the body'
})

const replaceHint = computed<string>(() => {
  if (adds.value) {
    return 'X-Debug: 1'
  }

  return props.rule.regex ? 'Groups: \\1 or \\g<name>; empty removes' : 'Empty removes what matched'
})

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Delete' && event.target === event.currentTarget) {
    event.preventDefault()
    emit('action', 'remove')
  }
}
</script>

<template>
  <ContextMenu>
    <ContextMenuTrigger as-child>
      <div class="p-rules__rule" :class="{ 'is-off': !rule.enabled }" tabindex="0" @keydown="onKey">
        <div class="p-rules__line">
          <button
            type="button"
            class="p-rules__switch"
            role="switch"
            :aria-checked="rule.enabled"
            :aria-label="rule.enabled ? 'Disable rule' : 'Enable rule'"
            @click="rule.enabled = !rule.enabled"
          >
            <span />
          </button>

          <span class="p-rules__word">In</span>

          <select v-model="rule.target" class="p-rules__pick" aria-label="Direction">
            <option value="request">requests</option>
            <option value="response">responses</option>
          </select>

          <span class="p-rules__word">rewrite the</span>

          <select v-model="rule.part" class="p-rules__pick" aria-label="Part">
            <option value="first_line">{{ rule.target === 'request' ? 'request line' : 'status line' }}</option>
            <option value="header">headers</option>
            <option value="body">body</option>
          </select>

          <button
            type="button"
            class="p-rules__not"
            :class="{ 'is-on': rule.regex }"
            :aria-pressed="rule.regex"
            title="Treat the match as a regular expression"
            @click="rule.regex = !rule.regex"
          >
            regex
          </button>

          <button
            type="button"
            class="p-rules__not"
            :class="{ 'is-on': rule.in_scope_only }"
            :aria-pressed="rule.in_scope_only"
            title="Only for hosts in your scope"
            @click="rule.in_scope_only = !rule.in_scope_only"
          >
            in scope
          </button>

          <button type="button" class="p-rules__remove" aria-label="Remove rule" @click="emit('action', 'remove')">
            <PIcon name="close" :size="13" />
          </button>
        </div>

        <div class="p-replace">
          <label class="p-replace__field">
            <span>{{ adds ? 'Add' : 'Find' }}</span>
            <input
              v-model="rule.match"
              class="p-rules__input is-mono"
              :placeholder="matchHint"
              aria-label="Find"
              spellcheck="false"
              maxlength="512"
            />
          </label>

          <label class="p-replace__field">
            <span>{{ adds ? 'Header' : 'Replace' }}</span>
            <input
              v-model="rule.replace"
              class="p-rules__input is-mono"
              :placeholder="replaceHint"
              aria-label="Replace with"
              spellcheck="false"
              maxlength="512"
            />
          </label>
        </div>

        <input v-model="rule.comment" class="p-rules__input p-replace__note" placeholder="Note (optional)" aria-label="Note" maxlength="256" />
      </div>
    </ContextMenuTrigger>

    <PObjectMenu :items="replaceRuleMenu(rule, index, count)" :label="rule.comment || 'Match and replace rule'" @pick="(action) => emit('action', action)" />
  </ContextMenu>
</template>

<style scoped src="./rule-editor.css"></style>

<style scoped>
.p-replace {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.p-replace__field {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.p-replace__field > span {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-replace__note {
  font-size: var(--t-sm);
}

@media (max-width: 639.98px) {
  .p-replace {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
