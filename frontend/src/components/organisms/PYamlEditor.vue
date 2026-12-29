<script setup lang="ts">
/**
 * YAML editor with line numbers and simple syntax highlighting.
 *
 * A transparent textarea sits exactly over the highlighted code so the
 * caret and selection are native while the colors come from the YAML
 * tokenizer in `@/utils/yaml`. Each token kind maps to a theme color via
 * `TOKEN_COLORS`. Highlighting only; validation is done by the backend and
 * its result is passed in through `status`.
 */

import { computed } from 'vue'
import { TOKEN_COLORS, tokenizeYamlLine } from '@/utils/yaml'

/**
 * Validation state shown in the footer bar.
 */
export interface YamlStatus {
  state: 'idle' | 'checking' | 'valid' | 'invalid'
  message?: string
  errors?: string[]
}

interface Props {
  modelValue: string
  readonly?: boolean
  status?: YamlStatus
}

const props = withDefaults(defineProps<Props>(), {
  readonly: false,
  status: () => ({ state: 'idle' }),
})

const emit = defineEmits<{ 'update:modelValue': [value: string] }>()

const INDENT = '  '

const lines = computed(() =>
  props.modelValue.split('\n').map((line, idx) => ({
    index: idx + 1,
    tokens: tokenizeYamlLine(line),
  })),
)

function onInput(event: Event): void {
  emit('update:modelValue', (event.target as HTMLTextAreaElement).value)
}

/**
 * Insert spaces on Tab instead of moving focus.
 */
function onTab(event: KeyboardEvent): void {
  if (props.readonly) {
    return
  }

  event.preventDefault()

  const area = event.target as HTMLTextAreaElement
  const { selectionStart, selectionEnd, value } = area

  area.value = `${value.slice(0, selectionStart)}${INDENT}${value.slice(selectionEnd)}`
  area.selectionStart = area.selectionEnd = selectionStart + INDENT.length
  emit('update:modelValue', area.value)
}
</script>

<template>
  <div class="p-yaml-editor">
    <div class="p-yaml-editor__scroll">
      <div class="p-yaml-editor__layers">
        <pre class="p-yaml-editor__pre" aria-hidden="true"><template v-for="line in lines" :key="line.index"><span class="p-yaml-editor__gutter">{{ line.index }}</span><code class="p-yaml-editor__code"><span
          v-for="(tok, ti) in line.tokens"
          :key="ti"
          :style="{ color: TOKEN_COLORS[tok.kind], fontStyle: tok.kind === 'comment' ? 'italic' : undefined }"
        >{{ tok.text }}</span></code></template></pre>

        <textarea
          class="p-yaml-editor__input"
          :value="modelValue"
          :readonly="readonly"
          spellcheck="false"
          autocapitalize="off"
          autocomplete="off"
          wrap="off"
          aria-label="Signature YAML"
          @input="onInput"
          @keydown.tab="onTab"
        />
      </div>
    </div>

    <footer class="p-yaml-editor__status" :class="`is-${status.state}`">
      <span class="p-yaml-editor__status-dot" />
      <span class="p-yaml-editor__status-text">
        {{
          status.message ??
          (status.state === 'checking'
            ? 'Checking…'
            : status.state === 'valid'
              ? 'Valid'
              : status.state === 'invalid'
                ? 'Invalid'
                : '')
        }}
      </span>
    </footer>

    <ul v-if="status.state === 'invalid' && status.errors?.length" class="p-yaml-editor__errors">
      <li v-for="(error, i) in status.errors" :key="i">{{ error }}</li>
    </ul>
  </div>
</template>

<style scoped>
.p-yaml-editor {
  flex: 1;
  display: flex;
  flex-direction: column;
  min-height: 0;
  background: var(--bg);
}

.p-yaml-editor__scroll {
  flex: 1;
  overflow: auto;
  min-height: 0;
}

.p-yaml-editor__layers {
  position: relative;
  min-width: max-content;
  min-height: 100%;
}

.p-yaml-editor__pre {
  margin: 0;
  padding: 0;
  display: grid;
  grid-template-columns: 50px 1fr;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
  white-space: pre;
  pointer-events: none;
}

.p-yaml-editor__gutter {
  padding: 0 12px 0 0;
  text-align: right;
  color: var(--fg-faint);
  user-select: none;
  border-right: 1px solid var(--line);
  font-variant-numeric: tabular-nums;
}

.p-yaml-editor__code {
  padding: 0 16px;
  font: inherit;
}

.p-yaml-editor__input {
  position: absolute;
  top: 0;
  left: 50px;
  right: 0;
  bottom: 0;
  width: calc(100% - 50px);
  margin: 0;
  padding: 0 16px;
  border: 0;
  outline: none;
  resize: none;
  overflow: hidden;
  background: transparent;
  color: transparent;
  caret-color: var(--fg);
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.7;
  letter-spacing: inherit;
  white-space: pre;
  tab-size: 2;
}

.p-yaml-editor__input::selection {
  background: var(--accent-soft);
  color: transparent;
}

.p-yaml-editor__status {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 16px;
  border-top: 1px solid var(--line);
  background: var(--bg-elev);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  color: var(--fg-subtle);
  flex-shrink: 0;
}

.p-yaml-editor__status-dot {
  width: 6px;
  height: 6px;
  border-radius: var(--r-full);
  background: var(--fg-faint);
}

.p-yaml-editor__status.is-valid .p-yaml-editor__status-dot {
  background: var(--ok);
}

.p-yaml-editor__status.is-invalid {
  color: var(--err);
}

.p-yaml-editor__status.is-invalid .p-yaml-editor__status-dot {
  background: var(--err);
}

.p-yaml-editor__status.is-checking .p-yaml-editor__status-dot {
  background: var(--accent);
}

.p-yaml-editor__errors {
  margin: 0;
  padding: 8px 16px 10px 30px;
  max-height: 140px;
  overflow: auto;
  border-top: 1px solid var(--line-soft);
  background: var(--bg-elev);
  font-family: var(--font-mono);
  font-size: var(--t-xs);
  line-height: 1.6;
  color: var(--err);
  flex-shrink: 0;
}
</style>
