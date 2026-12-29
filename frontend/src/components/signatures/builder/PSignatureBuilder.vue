<script setup lang="ts">
/**
 * The signature as a form: what it is, what each request sends and what
 * it looks for. It edits the same draft as Source, so both always agree,
 * and saves through the same validated path.
 *
 * It says plainly what it cannot do: built-ins are read-only, a source it
 * cannot write back exactly is left to Source, features it does not edit
 * are listed and kept as written, and comments (which a builder save
 * removes) need an explicit "edit anyway".
 */

import { computed } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import type { YamlStatus } from '@/components/organisms/PYamlEditor.vue'
import PBuilderChecks from './PBuilderChecks.vue'
import PBuilderMeta from './PBuilderMeta.vue'
import PBuilderRequest from './PBuilderRequest.vue'
import type { SignatureBuilder } from '@/composables/useSignatureBuilder'
import { isMap, type DocMap } from '@/utils/signatureDoc'

interface Props {
  builder:     SignatureBuilder
  isUser:      boolean
  dirty:       boolean
  saving:      boolean
  duplicating: boolean
  canCopy:     boolean
  status:      YamlStatus
}

const props = defineProps<Props>()

const emit = defineEmits<{
  save:      []
  revert:    []
  duplicate: []
  source:    []
}>()

const requests = computed<DocMap[]>(() => {
  const list = props.builder.doc.value?.requests

  return Array.isArray(list) ? list.filter(isMap) : []
})

const requestOptions = computed(() => requests.value.map((_request, index) => ({ value: String(index), label: `Request ${index + 1}` })))

const current = computed<string>({
  get: () => String(props.builder.request.value),
  set: (value) => (props.builder.request.value = Number(value)),
})

const active = computed<DocMap | null>(() => requests.value[props.builder.request.value] ?? null)
const commit = (): void => props.builder.commit()
</script>

<template>
  <section class="p-sig-builder">
    <header class="p-sig-builder__bar">
      <template v-if="isUser">
        <span class="p-sig-builder__state" :class="{ 'is-invalid': status.state === 'invalid' }">
          {{ status.state === 'invalid' ? status.errors?.[0] ?? status.message ?? 'Invalid signature' : dirty ? 'Unsaved changes' : 'Saved' }}
        </span>
        <PButton variant="ghost" :disabled="!dirty || saving" @click="emit('revert')">Revert</PButton>
        <PButton variant="primary" :disabled="saving || !dirty || status.state === 'invalid'" @click="emit('save')">
          <template #icon><PIcon name="check" :size="12" /></template>
          {{ saving ? 'Saving…' : 'Save' }}
        </PButton>
      </template>

      <template v-else>
        <span class="p-sig-builder__state">
          <PIcon name="lock" :size="12" />
          Built-in signatures are read-only. Duplicate one to build your own version.
        </span>
        <PButton variant="secondary" :disabled="duplicating || !canCopy" @click="emit('duplicate')">
          <template #icon><PIcon name="copy" :size="12" /></template>
          Duplicate
        </PButton>
      </template>
    </header>

    <p v-if="builder.locked.value" class="p-sig-builder__notice is-lock">
      The builder can't edit this signature. {{ builder.locked.value }}
      <button type="button" @click="emit('source')">Edit it in Source</button>
    </p>

    <template v-else-if="builder.doc.value">
      <p v-if="isUser && builder.analysis.value.comments && !builder.acceptedComments.value" class="p-sig-builder__notice">
        The source has {{ builder.analysis.value.comments }} {{ builder.analysis.value.comments === 1 ? 'comment' : 'comments' }}.
        Editing here rewrites the YAML without them.
        <button type="button" @click="builder.acceptedComments.value = true">Edit in the builder anyway</button>
        <button type="button" @click="emit('source')">Keep them, use Source</button>
      </p>

      <p v-if="builder.analysis.value.kept.length" class="p-sig-builder__notice is-quiet">
        Kept as written, edit in Source: {{ builder.analysis.value.kept.join(', ') }}.
      </p>

      <fieldset :disabled="builder.readonly.value" class="p-sig-builder__form">
        <PBuilderMeta :doc="builder.doc.value" :readonly="builder.readonly.value" @change="commit" />
      </fieldset>

      <PSegmented v-if="requests.length > 1" v-model="current" :options="requestOptions" label="Request" class="p-sig-builder__requests" />

      <fieldset :disabled="builder.readonly.value" class="p-sig-builder__form">
        <template v-if="active">
          <PBuilderRequest :key="`r${builder.request.value}`" :request="active" :readonly="builder.readonly.value" @change="commit" />
          <PBuilderChecks :key="`c${builder.request.value}`" :request="active" :readonly="builder.readonly.value" @change="commit" />
        </template>
      </fieldset>
    </template>
  </section>
</template>

<style scoped>
.p-sig-builder {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.p-sig-builder__bar {
  position: sticky;
  top: -32px;
  z-index: 2;
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  min-height: 48px;
  padding: 8px 12px;
  border-radius: var(--r-3);
  background: color-mix(in srgb, var(--surface-2) 92%, transparent);
  backdrop-filter: blur(8px);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-sig-builder__state {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-right: auto;
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-sig-builder__state.is-invalid {
  color: var(--err);
}

.p-sig-builder__notice {
  margin: 0;
  padding: 12px 14px;
  border-radius: var(--r-3);
  font-size: var(--t-base);
  line-height: 1.55;
  color: var(--warn);
  background: color-mix(in srgb, var(--warn) 8%, transparent);
}

.p-sig-builder__notice.is-lock {
  color: var(--fg-muted);
  background: var(--surface-2);
  box-shadow: inset 0 0 0 1px var(--line);
}

.p-sig-builder__notice.is-quiet {
  color: var(--fg-subtle);
  background: var(--surface-2);
}

.p-sig-builder__notice button {
  margin-left: 8px;
  font-weight: 500;
  color: var(--fg);
  text-decoration: underline;
  text-underline-offset: 3px;
}

.p-sig-builder__requests {
  align-self: flex-start;
}

.p-sig-builder__form {
  display: flex;
  flex-direction: column;
  gap: 14px;
  min-width: 0;
  margin: 0;
  padding: 0;
  border: 0;
}

@media (max-width: 639.98px) {
  .p-sig-builder__bar {
    flex-wrap: wrap;
  }

  .p-sig-builder__state {
    flex: 1 1 100%;
    white-space: normal;
  }
}
</style>
