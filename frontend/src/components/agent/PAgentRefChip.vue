<script setup lang="ts">
/**
 * A research reference in a conversation: the kind's icon and a short
 * description of the object (`utils/agent/refDescribe.ts`: "GET
 * chatgpt.com/backend-api/…" for a request, a note's title), or the
 * kind and number when nothing more is known. Opens the object in its
 * own module; in the composer it can be removed. Requests read in the
 * mono face, titles in the text face.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import { useOpenRef } from '@/composables/useOpenRef'
import { t } from '@/i18n'
import { useRefSources } from '@/composables/useRefSources'
import { describeRef, refIcon } from '@/utils/agent/refDescribe'
import { kindName, type AttachedRef } from '@/utils/agent/refs'
import { maskText } from '@/utils/secrets'

interface Props {
  item:       AttachedRef
  removable?: boolean
}

const props = withDefaults(defineProps<Props>(), {
  removable: false,
})

const emit = defineEmits<{ remove: [] }>()

const open = useOpenRef()
const sources = useRefSources()

const kind = computed<string>(() => kindName(props.item.kind))
const number = computed<string>(() => t('agent.refs.number', { kind: kind.value, id: props.item.id }))
const description = computed<string | null>(() => {
  const text = describeRef(props.item, sources.value)

  return text ? maskText(text) : null
})

const mono = computed<boolean>(() => props.item.kind === 'flow' && Boolean(description.value))
const hint = computed<string>(() => (description.value ? t('agent.refs.openWith', { what: number.value.toLowerCase(), description: description.value }) : t('agent.refs.open', { what: number.value.toLowerCase() })))
</script>

<template>
  <span class="p-chip" :class="{ 'is-removable': removable }">
    <button type="button" class="p-chip__open" :title="hint" :aria-label="hint" @click="open(item)">
      <PIcon :name="refIcon(item.kind)" :size="13" class="p-chip__icon" />
      <span class="p-chip__label" :class="{ 'is-mono': mono }">{{ description ?? number }}</span>
    </button>
    <button v-if="removable" type="button" class="p-chip__remove" :aria-label="t('agent.refs.remove', { what: number.toLowerCase() })" @click="emit('remove')">
      <PIcon name="close" :size="11" />
    </button>
  </span>
</template>

<style scoped>
.p-chip {
  display: inline-flex;
  align-items: center;
  max-width: 100%;
  height: 26px;
  border-radius: var(--r-2);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-base);
  transition:
    box-shadow var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-chip:hover {
  background: var(--surface-3);
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.p-chip__open {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  height: 100%;
  padding: 0 10px 0 8px;
  border-radius: var(--r-2);
  color: var(--fg);
}

.p-chip.is-removable .p-chip__open {
  padding-right: 4px;
}

.p-chip__open:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}

.p-chip__icon {
  flex-shrink: 0;
  color: var(--fg-subtle);
}

.p-chip__label {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 260px;
  line-height: 1;
}

.p-chip__label.is-mono {
  font-family: var(--font-mono);
  font-size: var(--t-sm);
}

.p-chip__remove {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 20px;
  height: 20px;
  margin-right: 3px;
  border-radius: var(--r-1);
  color: var(--fg-faint);
}

.p-chip__remove:hover {
  color: var(--fg);
  background: var(--hover);
}

.p-chip__remove:focus-visible {
  outline: 2px solid var(--focus);
  outline-offset: -2px;
}
</style>
