<script setup lang="ts">
/**
 * Where the attack goes and what it sends: the endpoint (scheme, host,
 * port), the request template with its positions, and the tools that
 * mark them: Add § (or the `§` key) on the selection, Auto (the
 * backend's suggestions: id-looking path segments and query, form, JSON
 * and cookie values) and Clear.
 */

import { ref } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PTemplateEditor from './PTemplateEditor.vue'
import { intruderApi } from '@/api/resources'
import type { AttackDraftState } from '@/composables/useAttackDraft'
import { useIntruderStore } from '@/stores/intruder'
import { useUiStore } from '@/stores/ui'
import { clearMarkers } from '@/utils/intruder'

interface Props {
  state: AttackDraftState
}

const props = defineProps<Props>()

const intruder = useIntruderStore()
const ui = useUiStore()

const editor = ref<InstanceType<typeof PTemplateEditor> | null>(null)
const suggesting = ref<boolean>(false)

async function auto(): Promise<void> {
  suggesting.value = true

  try {
    const preview = await intruderApi.positions(clearMarkers(props.state.draft.template))

    if (!preview.suggestions.length) {
      ui.notify('No ids or parameter values to mark')
    } else {
      props.state.draft.template = preview.auto
      ui.notify(`Marked ${preview.suggestions.length} ${preview.suggestions.length === 1 ? 'value' : 'values'}`)
    }
  } catch (error) {
    ui.fail(error)
  } finally {
    suggesting.value = false
  }
}

/**
 * Take a typed port; one that is not a port goes back to the saved one.
 */
function setPort(field: HTMLInputElement): void {
  const port = Number(field.value)

  if (Number.isInteger(port) && port >= 1 && port <= 65535) {
    props.state.draft.port = port
  } else {
    ui.notify('A port is a number from 1 to 65535', 'danger')
    field.value = String(props.state.draft.port)
  }
}
</script>

<template>
  <section class="p-attack-template">
    <div class="p-attack-template__endpoint">
      <select v-model="state.draft.scheme" :disabled="!state.editable.value" aria-label="Scheme">
        <option value="https">https</option>
        <option value="http">http</option>
      </select>
      <span>://</span>
      <input v-model.trim="state.draft.host" :readonly="!state.editable.value" spellcheck="false" aria-label="Host" placeholder="host" />
      <span>:</span>
      <input class="is-port" :value="state.draft.port" :readonly="!state.editable.value" inputmode="numeric" aria-label="Port" @change="setPort($event.target as HTMLInputElement)" />
    </div>

    <div class="p-attack-template__bar">
      <span class="p-attack-template__label">Request</span>
      <span class="p-attack-template__count">{{ state.positions.value.length }} {{ state.positions.value.length === 1 ? 'position' : 'positions' }}</span>
      <template v-if="state.editable.value">
        <button type="button" title="Mark the selection (§)" @click="editor?.mark()"><PIcon name="plus" :size="12" /> Add §</button>
        <button type="button" :disabled="suggesting" title="Mark id-looking path segments and query, form, JSON and cookie values" @click="auto">Auto</button>
        <button type="button" :disabled="!state.positions.value.length" @click="state.draft.template = clearMarkers(state.draft.template)">Clear</button>
      </template>
    </div>

    <PTemplateEditor ref="editor" v-model="state.draft.template" :readonly="!state.editable.value" @refused="ui.notify" />

    <ol v-if="state.positions.value.length" class="p-attack-template__positions">
      <li v-for="position in state.positions.value" :key="position.name">
        <span class="p-attack-template__name">§{{ position.name }}</span>
        <code>{{ position.base || 'empty insertion point' }}</code>
      </li>
    </ol>

    <p v-else class="p-attack-template__hint">Select a value and press <kbd>§</kbd> or Add §, or let Auto mark the parameters.</p>
  </section>
</template>

<style scoped>
.p-attack-template {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-height: 0;
}

.p-attack-template__endpoint {
  display: flex;
  align-items: center;
  gap: 4px;
  height: 34px;
  padding: 0 4px 0 6px;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-attack-template__endpoint select,
.p-attack-template__endpoint input {
  height: 26px;
  border: 0;
  outline: none;
  background: transparent;
  font: inherit;
  color: var(--fg);
}

.p-attack-template__endpoint input {
  flex: 1;
  min-width: 0;
}

.p-attack-template__endpoint input.is-port {
  flex: 0 0 56px;
}

.p-attack-template__bar {
  display: flex;
  align-items: center;
  gap: 6px;
}

.p-attack-template__label {
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg-faint);
}

.p-attack-template__count {
  margin-right: auto;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-attack-template__bar button {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg-muted);
  box-shadow: inset 0 0 0 1px var(--line);
  transition: background-color var(--dur-fast) var(--ease), color var(--dur-fast) var(--ease);
}

.p-attack-template__bar button:hover:not(:disabled) {
  color: var(--fg);
  background: var(--hover);
}

.p-attack-template__bar button:disabled {
  opacity: 0.4;
}

.p-attack-template__positions {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-attack-template__positions li {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 100%;
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-2);
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-attack-template__name {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  font-weight: 500;
  color: var(--fg);
}

.p-attack-template__positions code {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  color: var(--fg-muted);
}

.p-attack-template__hint {
  margin: 0;
  font-size: var(--t-sm);
  color: var(--fg-faint);
}

.p-attack-template__hint kbd {
  font-family: var(--font-mono);
  color: var(--fg);
}
</style>
