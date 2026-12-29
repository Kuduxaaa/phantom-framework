<script setup lang="ts">
/**
 * The settings of a step, opened in place under its title: the
 * parameters the step declares (choices, numbers within their bounds,
 * text) and, when there is more than one possibility, which earlier step
 * it reads from. How often it retries and its id sit under Advanced;
 * renaming rewires the steps that read from it.
 */

import { computed } from 'vue'
import PSelect from '@/components/atoms/PSelect.vue'
import type { NodeSpec, ParamSchema, WorkflowStep } from '@/api/workflowTypes'
import { useTargetsStore } from '@/stores/targets'
import { sources, type Nodes } from '@/utils/workflowGraph'

const props = defineProps<{
  step:  WorkflowStep
  spec:  NodeSpec | undefined
  steps: WorkflowStep[]
  nodes: Nodes
}>()

const emit = defineEmits<{ 'update:steps': [steps: WorkflowStep[]] }>()

const RETRIES = [0, 1, 2, 3].map((count) => ({ value: String(count), label: count === 0 ? 'No retry' : `${count} ${count === 1 ? 'time' : 'times'}` }))

const targets = useTargetsStore()

interface Field {
  name:     string
  label:    string
  kind:     'choice' | 'choices' | 'number' | 'text'
  options:  string[]
  min?:     number
  max?:     number
  required: boolean
}

function resolve(schema: ParamSchema | undefined): ParamSchema | undefined {
  if (!schema) {
    return undefined
  }

  const ref = schema.$ref ?? schema.anyOf?.find((item) => item.$ref || item.type !== 'null')?.$ref

  if (ref) {
    return props.spec?.params.$defs?.[ref.split('/').pop() ?? '']
  }

  return schema.anyOf?.find((item) => item.type !== 'null') ?? schema
}

const fields = computed<Field[]>(() => Object.entries(props.spec?.params.properties ?? {}).map(([name, raw]) => {
  const schema = resolve(raw) ?? raw
  const required = props.spec?.params.required?.includes(name) ?? false
  const label = name.replace(/_/g, ' ')

  if (schema.type === 'array') {
    const items = schema.items?.$ref ? props.spec?.params.$defs?.[schema.items.$ref.split('/').pop() ?? ''] : schema.items

    return { name, label, kind: 'choices', options: items?.enum ?? [], required }
  }

  if (schema.enum) {
    return { name, label, kind: 'choice', options: schema.enum, required }
  }

  if (schema.type === 'integer') {
    return { name, label, kind: 'number', options: [], min: schema.minimum, max: schema.maximum, required }
  }

  return { name, label, kind: 'text', options: [], required }
}))

const inputs = computed(() => (props.spec?.inputs ?? []).map((port) => {
  const found = sources(props.steps, props.nodes, props.step.id, port.name)
  const none = port.optional || !props.step.inputs?.[port.name] ? [{ value: '', label: port.optional ? 'Nothing' : 'Choose a step' }] : []

  return { name: port.name, optional: port.optional, count: found.length, options: [...none, ...found] }
}).filter((port) => port.count > 1 || (port.optional && port.count)))

const quiet = computed<boolean>(() => !fields.value.length && !inputs.value.length)

function choices(field: Field): { value: string; label: string }[] {
  const options = field.options.map((option) => ({ value: option, label: option.replace(/_/g, ' ') }))

  return value(field.name) === undefined ? [{ value: '', label: 'Choose' }, ...options] : options
}

function connect(input: string, source: string): void {
  const next = { ...(props.step.inputs ?? {}) }

  if (source) {
    next[input] = source
  } else {
    delete next[input]
  }

  patch({ inputs: next })
}

function value(name: string): unknown {
  const params = props.step.params ?? {}

  if (name in params) {
    return params[name]
  }

  return (resolve(props.spec?.params.properties?.[name]) ?? props.spec?.params.properties?.[name])?.default ?? props.spec?.params.properties?.[name]?.default
}

function patch(change: Partial<WorkflowStep>): void {
  emit('update:steps', props.steps.map((item) => (item.id === props.step.id ? { ...item, ...change } : item)))
}

function setParam(name: string, next: unknown): void {
  const params = { ...(props.step.params ?? {}) }

  if (next === '' || next === undefined || (Array.isArray(next) && !next.length)) {
    delete params[name]
  } else {
    params[name] = next
  }

  patch({ params })
}

function toggle(name: string, option: string): void {
  const current = (value(name) as string[] | undefined) ?? []

  setParam(name, current.includes(option) ? current.filter((item) => item !== option) : [...current, option])
}

function rename(next: string): void {
  const id = next.trim().toLowerCase()

  if (!id || id === props.step.id || props.steps.some((item) => item.id === id)) {
    return
  }

  const old = props.step.id

  emit('update:steps', props.steps.map((item) => ({
    ...(item.id === old ? { ...item, id } : item),
    inputs: Object.fromEntries(Object.entries(item.inputs ?? {}).map(([port, source]) => [port, source.startsWith(`${old}.`) ? `${id}.${source.slice(old.length + 1)}` : source])),
  })))
}
</script>

<template>
  <div class="p-wfi">
    <template v-for="field in fields" :key="field.name">
      <div v-if="field.kind === 'choices'" class="p-wfi__field" role="group" :aria-label="field.label">
        <span>{{ field.label }}</span>
        <div class="p-wfi__chips">
          <button v-for="option in field.options" :key="option" type="button" :aria-pressed="((value(field.name) as string[] | undefined) ?? []).includes(option)" @click="toggle(field.name, option)">{{ option.replace(/_/g, ' ') }}</button>
        </div>
      </div>

      <label v-else-if="field.kind === 'choice'" class="p-wfi__field">
        <span>{{ field.label }}</span>
        <PSelect :model-value="String(value(field.name) ?? '')" :options="choices(field)" :label="field.label" size="sm" @update:model-value="(next) => setParam(field.name, next)" />
      </label>

      <label v-else class="p-wfi__field">
        <span>{{ field.label }}</span>
        <input v-if="field.kind === 'number'" type="number" class="is-short" :min="field.min" :max="field.max" :value="value(field.name) as number" @change="setParam(field.name, Number(($event.target as HTMLInputElement).value))">
        <input
          v-else
          :value="(value(field.name) as string | undefined) ?? ''"
          :placeholder="field.required ? 'Required' : 'Optional'"
          :list="step.kind === 'scan.start' && field.name === 'target' ? 'p-wfi-targets' : undefined"
          spellcheck="false"
          @change="setParam(field.name, ($event.target as HTMLInputElement).value)"
        >
      </label>
    </template>

    <datalist v-if="step.kind === 'scan.start'" id="p-wfi-targets">
      <option v-for="target in targets.items" :key="target.id" :value="target.identifier" />
    </datalist>

    <label v-for="port in inputs" :key="port.name" class="p-wfi__field">
      <span>Uses</span>
      <PSelect :model-value="step.inputs?.[port.name] ?? ''" :options="port.options" label="Reads from" size="sm" @update:model-value="(next) => connect(port.name, next)" />
    </label>

    <p v-if="quiet" class="p-wfi__quiet">Nothing to set.</p>

    <details class="p-wfi__more">
      <summary>Advanced</summary>

      <label class="p-wfi__field">
        <span>If it fails, retry</span>
        <PSelect :model-value="String(step.retries ?? 0)" :options="RETRIES" label="Retries" size="sm" @update:model-value="(next) => patch({ retries: Number(next) })" />
      </label>

      <label class="p-wfi__field">
        <span>Step id</span>
        <input class="is-mono" :value="step.id" spellcheck="false" maxlength="32" @change="rename(($event.target as HTMLInputElement).value)">
      </label>
    </details>
  </div>
</template>

<style scoped>
.p-wfi {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.p-wfi__field {
  display: grid;
  grid-template-columns: 116px minmax(0, 1fr);
  align-items: center;
  gap: 12px;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-wfi__field > span:first-child::first-letter {
  text-transform: uppercase;
}

.p-wfi__field[role='group'] {
  align-items: baseline;
}

.p-wfi__field input {
  width: 100%;
  max-width: 340px;
  height: 30px;
  padding: 0 10px;
  border: 0;
  border-radius: var(--r-2);
  outline: none;
  background: var(--surface-3);
  font: inherit;
  color: var(--fg);
}

.p-wfi__field input.is-short {
  max-width: 96px;
}

.p-wfi__field input.is-mono {
  max-width: 200px;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-wfi__field input::placeholder {
  color: var(--fg-faint);
}

.p-wfi__field input:focus-visible {
  box-shadow: 0 0 0 1px var(--focus);
}

.p-wfi__field :deep(.p-select) {
  justify-self: start;
}

.p-wfi__chips {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.p-wfi__chips button {
  height: 26px;
  padding: 0 10px;
  border-radius: var(--r-1);
  background: var(--surface-3);
  font-size: var(--t-base);
  color: var(--fg-muted);
  transition: color var(--dur-fast) var(--ease), background-color var(--dur-fast) var(--ease);
}

.p-wfi__chips button:hover {
  color: var(--fg);
}

.p-wfi__chips button[aria-pressed='true'] {
  background: var(--fg);
  color: var(--bg);
}

.p-wfi__chips button:focus-visible,
.p-wfi__more summary:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}

.p-wfi__quiet {
  margin: 0;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-wfi__more summary {
  width: fit-content;
  font-size: var(--t-base);
  color: var(--fg-faint);
  cursor: pointer;
}

.p-wfi__more summary:hover {
  color: var(--fg-muted);
}

.p-wfi__more .p-wfi__field {
  margin-top: 12px;
}

@media (max-width: 639.98px) {
  .p-wfi__field {
    grid-template-columns: minmax(0, 1fr);
    gap: 6px;
  }
}
</style>
