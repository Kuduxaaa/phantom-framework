<script setup lang="ts">
/**
 * One skill in the library: name, id, where it lives and an "off" mark,
 * with its right-click menu (`utils/menus/skill.ts`). Delete, for a skill
 * the user owns, is confirmed in the row; the Delete key asks too.
 */

import { computed, nextTick, ref } from 'vue'
import PNavRow from '@/components/molecules/PNavRow.vue'
import PObjectMenu from '@/components/molecules/PObjectMenu.vue'
import PRowConfirm from '@/components/molecules/PRowConfirm.vue'
import { ContextMenu, ContextMenuTrigger } from '@/components/ui/context-menu'
import type { SkillSummary } from '@/api/skillTypes'
import { useSkillActions } from '@/composables/useSkillActions'
import { t } from '@/i18n'
import { useSkillsStore } from '@/stores/skills'
import { skillMenu, type SkillAction } from '@/utils/menus/skill'

interface Props {
  skill:  SkillSummary
  active: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ select: [id: string] }>()

const skills = useSkillsStore()
const actions = useSkillActions()

const confirming = ref<boolean>(false)
const root = ref<HTMLElement | null>(null)

const items = computed(() => skillMenu(props.skill, skills.library))

function refocus(): void {
  void nextTick(() => root.value?.querySelector<HTMLElement>('.p-nav-row')?.focus())
}

async function remove(): Promise<void> {
  if (!(await actions.remove(props.skill))) {
    confirming.value = false
    refocus()
  }
}

function run(action: SkillAction): void {
  const skill = props.skill

  switch (action) {
    case 'open':      emit('select', skill.id); break
    case 'enable':    void actions.setEnabled(skill, true); break
    case 'disable':   void actions.setEnabled(skill, false); break
    case 'customize': void actions.customize(skill); break
    case 'vault':     void actions.copyToVault(skill); break
    case 'export':    actions.exportSkill(skill); break
    case 'copy':      void actions.copyId(skill); break
    case 'delete':    confirming.value = true; break
  }
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Delete' && props.skill.scope !== 'builtin') {
    event.preventDefault()
    confirming.value = true
  }
}

function keep(): void {
  confirming.value = false
  refocus()
}
</script>

<template>
  <div ref="root">
    <PRowConfirm v-if="confirming" :message="t('skills.hero.confirm')" :busy="actions.busy.value" @keep="keep" @confirm="remove" />

    <ContextMenu v-else :modal="false">
      <ContextMenuTrigger as-child>
        <PNavRow
          :active="active"
          :label="skill.name"
          :title="skill.id"
          :class="{ 'is-off': !skill.enabled }"
          @click="emit('select', skill.id)"
          @keydown="onKey"
        >
          <template v-if="!skill.enabled || skill.flag_count" #trailing>
            <span v-if="skill.flag_count" class="p-skill-row__flag" :title="t('skills.overview.flags')">!</span>
            <span v-if="!skill.enabled" class="p-skill-row__off">{{ t('skills.side.off') }}</span>
          </template>
        </PNavRow>
      </ContextMenuTrigger>

      <PObjectMenu :items="items" :label="skill.id" mono @pick="run" />
    </ContextMenu>
  </div>
</template>

<style scoped>
.p-skill-row__off {
  font-size: 10.5px;
  font-weight: 500;
  color: var(--fg-faint);
}

.p-skill-row__flag {
  display: inline-grid;
  place-items: center;
  width: 15px;
  height: 15px;
  margin-right: 4px;
  border-radius: 50%;
  font-size: 10px;
  font-weight: 500;
  color: var(--warn);
  background: transparent;
  box-shadow: inset 0 0 0 1.5px var(--warn);
}

.is-off {
  opacity: 0.55;
}
</style>
