<script setup lang="ts">
/**
 * Where the active tab sends: the address in the request footer, and a
 * popover to change its scheme, host and port. A request line with a full
 * URL decides the address itself, so there is nothing to set then. When
 * the Host header named the old address, it follows the new one.
 */

import { computed, ref } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import type { TabRead } from '@/api/repeaterTypes'
import { parseTarget, requestTarget, type TargetInput } from '@/utils/repeaterTarget'

interface Props {
  tab: TabRead
}

const props = defineProps<Props>()

const emit = defineEmits<{ change: [value: TargetInput] }>()

const SCHEMES: { value: 'https' | 'http'; label: string }[] = [
  { value: 'https', label: 'HTTPS' },
  { value: 'http', label: 'HTTP' },
]

const open = ref<boolean>(false)
const scheme = ref<'https' | 'http'>('https')
const address = ref<string>('')
const field = ref<HTMLInputElement | null>(null)

const target = computed(() => requestTarget(props.tab))
const parsed = computed(() => parseTarget(address.value, scheme.value))

function show(value: boolean): void {
  open.value = value

  if (value) {
    scheme.value = target.value.scheme
    address.value = target.value.authority
  }
}

function save(): void {
  if (parsed.value) {
    emit('change', parsed.value)
    open.value = false
  }
}
</script>

<template>
  <span v-if="target.fixed" class="p-target" title="The request line names the full address">{{ target.text }}</span>

  <Popover v-else :open="open" @update:open="show">
    <PopoverTrigger as-child>
      <button type="button" class="p-target is-button" :class="{ 'is-missing': !target.authority }" title="Change where this request goes">
        {{ target.text }}
        <PIcon name="chevron-down" :size="11" />
      </button>
    </PopoverTrigger>

    <PopoverContent align="start" side="top" :side-offset="8" class="w-72 p-0" @open-auto-focus.prevent="field?.select()">
      <form class="p-target__form" @submit.prevent="save">
        <span class="p-target__label">Send to</span>
        <PSegmented v-model="scheme" class="p-target__scheme" :options="SCHEMES" label="Scheme" />
        <input ref="field" v-model="address" class="p-target__input" aria-label="Host and port" placeholder="shop.example.com or 127.0.0.1:8080" spellcheck="false" autocomplete="off" />
        <PButton type="submit" class="p-target__use" variant="accent" :disabled="!parsed">Use this address</PButton>
      </form>
    </PopoverContent>
  </Popover>
</template>

<style scoped>
.p-target {
  max-width: 260px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--fg-muted);
}

.p-target.is-button {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 26px;
  padding: 0 8px;
  border-radius: var(--r-2);
  cursor: pointer;
}

.p-target.is-button:hover {
  background: var(--hover);
  color: var(--fg);
}

.p-target.is-missing {
  color: var(--warn);
}

.p-target__form {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 10px;
  padding: 14px;
}

.p-target__scheme {
  align-self: flex-start;
}

.p-target__use {
  justify-content: center;
}

.p-target__label {
  font-size: 12px;
  color: var(--fg-faint);
}

.p-target__input {
  height: 34px;
  padding: 0 10px;
  border: 0;
  outline: none;
  border-radius: var(--r-2);
  background: var(--bg-sunken);
  font-family: var(--font-mono);
  font-size: 12.5px;
  color: var(--fg);
}

.p-target__input:focus {
  box-shadow: inset 0 0 0 1px var(--focus);
}
</style>
