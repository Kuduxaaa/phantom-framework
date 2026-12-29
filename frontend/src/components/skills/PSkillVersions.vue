<script setup lang="ts">
/**
 * The versions of a skill, newest first, with who saved each one. Picking
 * an older version shows what changed between it and the current one (the
 * changed fields and a unified diff of their SKILL.md texts); an owned
 * skill can restore it, which saves it again as a new version. A skill
 * with a single version just says so.
 */

import { computed, ref, watch } from 'vue'
import PButton from '@/components/atoms/PButton.vue'
import { skillsApi } from '@/api/resources'
import type { Skill, SkillDiff, SkillVersionSummary } from '@/api/skillTypes'
import { formatDateTime } from '@/i18n/format'
import { t } from '@/i18n'
import { useSkillsStore } from '@/stores/skills'
import { useUiStore } from '@/stores/ui'
import { editable } from '@/utils/skills/library'

interface Props {
  skill: Skill
}

const props = defineProps<Props>()

const skills = useSkillsStore()
const ui = useUiStore()

const versions = ref<SkillVersionSummary[]>([])
const picked = ref<number | null>(null)
const diff = ref<SkillDiff | null>(null)
const restoring = ref<boolean>(false)

const current = computed<number>(() => props.skill.number)
const canRestore = computed<boolean>(() => editable(props.skill))

const lines = computed(() => (diff.value?.diff ?? '').split('\n').filter((line) => line.length).map((text) => ({
  text,
  kind: text.startsWith('@@') ? 'hunk' : text.startsWith('+++') || text.startsWith('---') ? 'file' : text.startsWith('+') ? 'add' : text.startsWith('-') ? 'del' : 'same',
})))

/**
 * A backend time (UTC, possibly without a zone) in the interface language.
 */
function when(value: string): string {
  return formatDateTime(new Date(/[zZ]|[+-]\d\d:\d\d$/.test(value) ? value : `${value}Z`))
}

async function load(): Promise<void> {
  try {
    versions.value = await skillsApi.versions(props.skill.id, props.skill.scope)
    picked.value = null
    diff.value = null
  } catch (error) {
    ui.fail(error)
  }
}

async function pick(number: number): Promise<void> {
  if (number === current.value) {
    return
  }

  picked.value = number

  try {
    const found = await skillsApi.diff(props.skill.id, number, current.value, props.skill.scope)

    if (picked.value === number) {
      diff.value = found
    }
  } catch (error) {
    ui.fail(error)
  }
}

async function restore(): Promise<void> {
  if (picked.value === null) {
    return
  }

  restoring.value = true

  try {
    const restored = await skills.restore(props.skill, picked.value)

    ui.notify(t('skills.done.restored', { name: restored.name, version: restored.version }))
  } catch (error) {
    ui.fail(error)
  } finally {
    restoring.value = false
  }
}

watch(() => `${props.skill.scope}:${props.skill.id}:${props.skill.number}`, () => void load(), { immediate: true })
</script>

<template>
  <p v-if="versions.length === 1" class="p-skill-ver__single">
    {{ t('skills.versions.single', { version: versions[0]!.version }) }}
    <template v-if="versions[0]!.created_at">{{ when(versions[0]!.created_at) }}.</template>
  </p>

  <div v-else-if="versions.length" class="p-skill-ver">
    <ol class="p-skill-ver__list">
      <li v-for="version in versions" :key="version.number">
        <button
          type="button"
          :class="{ 'is-picked': picked === version.number, 'is-current': version.current }"
          :aria-pressed="picked === version.number"
          @click="pick(version.number)"
        >
          <span class="p-skill-ver__head">
            <span class="p-skill-ver__mono">v{{ version.version }}</span>
            <span v-if="version.current" class="p-skill-ver__current">{{ t('skills.versions.current') }}</span>
          </span>
          <span class="p-skill-ver__meta">
            {{ t('skills.versions.by', { actor: version.actor }) }}
            <template v-if="version.created_at"> · {{ when(version.created_at) }}</template>
            <template v-if="version.restored_from"> · {{ t('skills.versions.restoredFrom', { number: version.restored_from }) }}</template>
            <template v-if="version.flag_count"> · {{ t('skills.versions.flagged', { count: version.flag_count }) }}</template>
          </span>
        </button>
      </li>
    </ol>

    <section class="p-skill-ver__diff">
      <p v-if="!diff" class="p-skill-ver__quiet">{{ t('skills.versions.pick') }}</p>

      <template v-else>
        <header>
          <div>
            <h3>{{ t('skills.versions.compare', { from: diff.from_version, to: diff.to_version }) }}</h3>
            <p v-if="diff.changed.length">{{ t('skills.versions.changed', { fields: diff.changed.join(', ') }) }}</p>
          </div>
          <PButton v-if="canRestore" variant="secondary" :disabled="restoring" @click="restore">
            {{ restoring ? t('skills.versions.restoring') : t('skills.versions.restore') }}
          </PButton>
        </header>

        <p v-if="!lines.length" class="p-skill-ver__quiet">{{ t('skills.versions.noChanges') }}</p>
        <pre v-else class="p-skill-ver__code"><span v-for="(line, index) in lines" :key="index" :class="`is-${line.kind}`">{{ line.text }}
</span></pre>
      </template>
    </section>
  </div>
</template>

<style scoped>
.p-skill-ver__single {
  margin: 0;
  font-size: var(--t-md);
  color: var(--fg-subtle);
}

.p-skill-ver {
  display: grid;
  grid-template-columns: 260px minmax(0, 1fr);
  gap: 24px;
  align-items: start;
}

@container (max-width: 760px) {
  .p-skill-ver {
    grid-template-columns: minmax(0, 1fr);
  }
}

.p-skill-ver__list {
  display: grid;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-skill-ver__list button {
  display: grid;
  gap: 3px;
  width: 100%;
  padding: 9px 10px;
  border-radius: var(--r-2);
  text-align: left;
  color: var(--fg);
  transition: background var(--dur) var(--ease);
}

.p-skill-ver__list button:hover {
  background: var(--surface-2);
}

.p-skill-ver__list button.is-picked {
  background: var(--active);
}

.p-skill-ver__list button.is-current {
  cursor: default;
}

.p-skill-ver__head {
  display: flex;
  align-items: center;
  gap: 8px;
}

.p-skill-ver__mono {
  font-family: var(--font-mono);
  font-size: var(--t-base);
  font-weight: 500;
}

.p-skill-ver__current {
  margin-left: auto;
  font-size: var(--t-sm);
  font-weight: 400;
  color: var(--fg);
}

.p-skill-ver__meta {
  font-size: var(--t-sm);
  line-height: 1.4;
  color: var(--fg-subtle);
}

.p-skill-ver__diff {
  min-width: 0;
  border-radius: var(--r-3);
  background: var(--bg-sunken);
  overflow: hidden;
}

.p-skill-ver__diff header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 12px 14px;
  box-shadow: inset 0 -1px 0 var(--line-soft);
}

.p-skill-ver__diff h3 {
  margin: 0;
  font-size: var(--t-base);
  font-weight: 500;
}

.p-skill-ver__diff header p {
  margin: 3px 0 0;
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

.p-skill-ver__quiet {
  margin: 0;
  padding: 20px 16px;
  font-size: var(--t-base);
  color: var(--fg-faint);
}

.p-skill-ver__code {
  margin: 0;
  padding: 10px 0;
  max-height: 560px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: var(--t-sm);
  line-height: 1.6;
}

.p-skill-ver__code span {
  display: block;
  padding: 0 14px;
  white-space: pre-wrap;
  color: var(--fg-muted);
}

.p-skill-ver__code .is-add {
  color: var(--ok);
  background: color-mix(in srgb, var(--ok) 10%, transparent);
}

.p-skill-ver__code .is-del {
  color: var(--err);
  background: color-mix(in srgb, var(--err) 10%, transparent);
}

.p-skill-ver__code .is-hunk,
.p-skill-ver__code .is-file {
  color: var(--fg-faint);
}

@media (max-width: 899.98px) {
  .p-skill-ver {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
