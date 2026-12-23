<script setup lang="ts">
/**
 * Skills: the library beside the open skill, shown as an overview (its
 * checklist, method, sections and facts), its SKILL.md source and its
 * versions. A new skill opens the source with a starter text; an
 * imported SKILL.md lands in the user's library. The tab is a UI
 * preference. The library follows the active vault: its own skills, the
 * user's and the built-in ones.
 */

import { useLocalStorage } from '@vueuse/core'
import { useRoute } from 'vue-router'
import { computed, onMounted, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import PEmptyTorii from '@/components/atoms/PEmptyTorii.vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PMainPanel from '@/components/organisms/PMainPanel.vue'
import PSkillHero from '@/components/skills/PSkillHero.vue'
import PSkillOverview from '@/components/skills/PSkillOverview.vue'
import PSkillSidebar from '@/components/skills/PSkillSidebar.vue'
import PSkillSource from '@/components/skills/PSkillSource.vue'
import PSkillVersions from '@/components/skills/PSkillVersions.vue'
import PTargetTabs, { type TargetTab } from '@/components/targets/PTargetTabs.vue'
import { ApiError } from '@/api/http'
import { useSkillActions } from '@/composables/useSkillActions'
import { useSkillDraft } from '@/composables/useSkillDraft'
import { t } from '@/i18n'
import { useSkillsStore } from '@/stores/skills'
import { useUiStore } from '@/stores/ui'

type SkillTab = 'overview' | 'source' | 'versions'

const tab = useLocalStorage<SkillTab>('phantom.skills.tab', 'overview')

const skills = useSkillsStore()
const ui = useUiStore()
const actions = useSkillActions()
const editor = useSkillDraft()

const confirming = ref<boolean>(false)

const skill = computed(() => (skills.detail && skills.detail.id === skills.activeId ? skills.detail : null))

const tabs = computed<TargetTab<SkillTab>[]>(() => [
  { id: 'overview', label: t('skills.tabs.overview') },
  { id: 'source',   label: editor.dirty.value ? `${t('skills.tabs.source')} ·` : t('skills.tabs.source') },
  { id: 'versions', label: t('skills.tabs.versions') },
])

function select(id: string): void {
  confirming.value = false
  skills.select(id).catch(ui.fail)
}

function create(): void {
  editor.target.value = null
  skills.startNew()
}

async function importFile(file: File): Promise<void> {
  try {
    const imported = await skills.importSkill(await file.text(), null)

    ui.notify(t('skills.done.imported', { name: imported.name }))
  } catch (error) {
    ui.fail(error instanceof ApiError && error.status === 409 ? new Error(t('skills.done.exists')) : error)
  }
}

async function remove(): Promise<void> {
  if (skill.value && (await actions.remove(skill.value))) {
    confirming.value = false
  }
}

const route = useRoute()

/**
 * Open the skill a link names (`/skills?skill=<id>`, e.g. from a chip in a
 * conversation) once the library is loaded.
 */
async function openLinked(): Promise<void> {
  const wanted = typeof route.query.skill === 'string' ? route.query.skill : ''

  if (wanted && skills.items.some((item) => item.id === wanted) && skills.activeId !== wanted) {
    tab.value = 'overview'
    await skills.select(wanted)
  }
}

onMounted(async () => {
  try {
    if (!skills.loaded) {
      await skills.load()
    }

    await openLinked()
  } catch (error) {
    ui.fail(error)
  }
})

watch(() => route.query.skill, () => void openLinked().catch(ui.fail))

watch(() => skills.activeId, () => {
  confirming.value = false
})
</script>

<template>
  <PSkillSidebar @select="select" @create="create" @import="importFile" />

  <PMainPanel>
    <Transition name="p-skill-swap" mode="out-in">
      <div v-if="skills.creating" key="new" class="p-skill p-page">
        <div class="p-page__head p-page__head--rule">
          <header class="p-skill__new">
            <span>{{ t('skills.title') }}</span>
            <h1>{{ t('skills.create.title') }}</h1>
          </header>
        </div>

        <div class="p-page__body">
          <PSkillSource
            v-model="editor.draft.value"
            v-model:target="editor.target.value"
            :can-edit="true"
            :creating="true"
            :dirty="editor.dirty.value"
            :saving="editor.saving.value"
            :busy="actions.busy.value"
            :status="editor.status.value"
            :vault-id="skills.library"
            @save="editor.save"
            @cancel="skills.cancelNew"
          />
        </div>
      </div>

      <div v-else-if="skill" :key="`${skill.scope}:${skill.id}`" class="p-skill p-page">
        <div class="p-page__head">
          <PSkillHero
            v-model:confirming="confirming"
            :skill="skill"
            :category="skills.label(skill.category)"
            :library="skills.library"
            :busy="actions.busy.value"
            @toggle="(value: boolean) => actions.setEnabled(skill!, value)"
            @customize="actions.customize(skill!)"
            @vault="actions.copyToVault(skill!)"
            @export="actions.exportSkill(skill!)"
            @remove="remove"
          />

          <PTargetTabs v-model="tab" :tabs="tabs" />
        </div>

        <div class="p-page__body">
          <PSkillOverview v-if="tab === 'overview'" :skill="skill" />

          <PSkillSource
            v-else-if="tab === 'source'"
            v-model="editor.draft.value"
            v-model:target="editor.target.value"
            :can-edit="editor.canEdit.value"
            :creating="false"
            :dirty="editor.dirty.value"
            :saving="editor.saving.value"
            :busy="actions.busy.value"
            :status="editor.status.value"
            :vault-id="skills.library"
            @save="editor.save"
            @revert="editor.revert"
            @customize="actions.customize(skill!)"
          />

          <PSkillVersions v-else :skill="skill" />
        </div>
      </div>

      <PEmptyTorii v-else-if="skills.loaded && !skills.items.length" key="empty" :title="t('skills.empty.title')" :hint="t('skills.empty.hint')">
        <template #action>
          <PButton variant="secondary" @click="create">
            <template #icon><PIcon name="plus" :size="12" /></template>
            {{ t('skills.side.new') }}
          </PButton>
        </template>
      </PEmptyTorii>

      <div v-else key="loading" class="p-skill p-skill--loading" role="status" aria-busy="true">
        <span class="phantom-skeleton" aria-hidden="true" />
        <span class="phantom-skeleton" aria-hidden="true" />
      </div>
    </Transition>
  </PMainPanel>
</template>

<style scoped>
.p-skill .p-page__body {
  container-type: inline-size;
}

.p-skill__new span {
  font-size: 12px;
  font-weight: 400;
  color: var(--fg-faint);
}

.p-skill__new h1 {
  margin: 4px 0 0;
  font-family: var(--font-display);
  font-size: 22px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.15;
}

.p-skill--loading {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 22px;
  padding: 32px 48px;
}

.p-skill--loading span {
  width: 100%;
  max-width: 1180px;
  margin-inline: auto;
  height: 120px;
  border-radius: var(--r-4);
}

.p-skill-swap-enter-active,
.p-skill-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur-slow) var(--ease-out);
}

.p-skill-swap-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-skill-swap-leave-to {
  opacity: 0;
}
</style>
