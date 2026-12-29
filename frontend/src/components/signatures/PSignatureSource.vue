<script setup lang="ts">
/**
 * The signature's YAML source. Custom signatures are edited in place with
 * live validation and saved or reverted from the bar above the editor;
 * built-in signatures are read-only, with duplicating as the way to edit.
 */

import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PYamlEditor, { type YamlStatus } from '@/components/organisms/PYamlEditor.vue'

interface Props {
  isUser:      boolean
  dirty:       boolean
  saving:      boolean
  duplicating: boolean
  canCopy:     boolean
  status:      YamlStatus
}

defineProps<Props>()

const draft = defineModel<string>({ required: true })

const emit = defineEmits<{
  save:      []
  revert:    []
  duplicate: []
}>()
</script>

<template>
  <section class="p-sig-source">
    <header>
      <template v-if="isUser">
        <span class="p-sig-source__state">{{ dirty ? 'Unsaved changes' : 'Saved' }}</span>
        <PButton variant="ghost" :disabled="!dirty || saving" @click="emit('revert')">Revert</PButton>
        <PButton variant="primary" :disabled="saving || !dirty || status.state === 'invalid'" @click="emit('save')">
          <template #icon><PIcon name="check" :size="12" /></template>
          {{ saving ? 'Saving…' : 'Save' }}
        </PButton>
      </template>

      <template v-else>
        <span class="p-sig-source__state">
          <PIcon name="lock" :size="12" />
          Built-in signatures are read-only. Duplicate one to make your own version.
        </span>
        <PButton variant="secondary" :disabled="duplicating || !canCopy" @click="emit('duplicate')">
          <template #icon><PIcon name="copy" :size="12" /></template>
          Duplicate
        </PButton>
      </template>
    </header>

    <div class="p-sig-source__editor">
      <PYamlEditor v-model="draft" :readonly="!isUser" :status="status" />
    </div>
  </section>
</template>

<style scoped>
.p-sig-source {
  flex: 1;
  min-height: 480px;
  display: flex;
  flex-direction: column;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
  overflow: hidden;
}

.p-sig-source header {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 8px;
  min-height: 48px;
  padding: 8px 12px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-sig-source__state {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-right: auto;
  font-size: var(--t-base);
  color: var(--fg-subtle);
}

.p-sig-source__editor {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
</style>
