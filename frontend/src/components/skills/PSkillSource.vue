<script setup lang="ts">
/**
 * The skill's SKILL.md. An owned skill is edited in place, checked by
 * the backend while typing, and saved as a new version or reverted;
 * a new skill also picks the library it goes to and is created from
 * here. Built-in skills are read-only, with Customize as the way to edit.
 */

import PButton from '@/components/atoms/PButton.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PYamlEditor, { type YamlStatus } from '@/components/organisms/PYamlEditor.vue'
import type { SkillLibrary } from '@/api/skillTypes'
import { t } from '@/i18n'

interface Props {
  canEdit:   boolean
  creating:  boolean
  dirty:     boolean
  saving:    boolean
  busy:      boolean
  status:    YamlStatus
  vaultId:   SkillLibrary
}

defineProps<Props>()

const draft = defineModel<string>({ required: true })
const target = defineModel<SkillLibrary>('target', { required: true })

const emit = defineEmits<{
  save:      []
  revert:    []
  cancel:    []
  customize: []
}>()
</script>

<template>
  <section class="p-skill-src">
    <header>
      <template v-if="creating">
        <span class="p-skill-src__state">{{ t('skills.create.hint') }}</span>
        <div v-if="vaultId !== null" class="p-skill-src__where">
          <span>{{ t('skills.create.where') }}</span>
          <PSegmented
            :model-value="target === null ? 'global' : 'vault'"
            :options="[{ value: 'global', label: t('skills.create.global') }, { value: 'vault', label: t('skills.create.vault') }]"
            :label="t('skills.create.where')"
            @update:model-value="(value: string) => target = value === 'vault' ? vaultId : null"
          />
        </div>
        <PButton variant="ghost" :disabled="saving" @click="emit('cancel')">{{ t('skills.create.cancel') }}</PButton>
        <PButton variant="primary" :disabled="saving || status.state !== 'valid'" @click="emit('save')">
          <template #icon><PIcon name="check" :size="12" /></template>
          {{ saving ? t('skills.create.creating') : t('skills.create.submit') }}
        </PButton>
      </template>

      <template v-else-if="canEdit">
        <span class="p-skill-src__state">{{ dirty ? t('skills.source.unsaved') : t('skills.source.saved') }}</span>
        <PButton variant="ghost" :disabled="!dirty || saving" @click="emit('revert')">{{ t('skills.source.revert') }}</PButton>
        <PButton variant="primary" :disabled="saving || !dirty || status.state !== 'valid'" @click="emit('save')">
          <template #icon><PIcon name="check" :size="12" /></template>
          {{ saving ? t('skills.source.saving') : t('skills.source.save') }}
        </PButton>
      </template>

      <template v-else>
        <span class="p-skill-src__state">
          <PIcon name="lock" :size="12" />
          {{ t('skills.source.readOnly') }}
        </span>
        <PButton variant="secondary" :disabled="busy" @click="emit('customize')">
          <template #icon><PIcon name="copy" :size="12" /></template>
          {{ t('skills.hero.customize') }}
        </PButton>
      </template>
    </header>

    <div class="p-skill-src__editor">
      <PYamlEditor v-model="draft" :readonly="!canEdit" :status="status" />
    </div>
  </section>
</template>

<style scoped>
.p-skill-src {
  flex: 1;
  min-height: 520px;
  display: flex;
  flex-direction: column;
  border-radius: var(--r-4);
  box-shadow: inset 0 0 0 1px var(--line);
  overflow: hidden;
}

.p-skill-src header {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px;
  min-height: 48px;
  padding: 8px 12px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-skill-src__state {
  flex: 1;
  min-width: 200px;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-skill-src__where {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-right: 6px;
  font-size: 12px;
  color: var(--fg-subtle);
}

.p-skill-src__editor {
  flex: 1;
  min-height: 0;
  display: flex;
  flex-direction: column;
}
</style>
