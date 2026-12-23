<script setup lang="ts">
/**
 * Top of a skill: the name and summary, version, author
 * and where it lives (with what it overrides), the on switch (for one
 * vault in a vault's view), and the actions: customize or copy into the
 * vault, export, delete (owned skills, confirmed in place) and new.
 */

import { computed } from 'vue'
import PMoreMenu from '@/components/molecules/PMoreMenu.vue'
import PButton from '@/components/atoms/PButton.vue'
import PToggle from '@/components/atoms/PToggle.vue'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import type { Skill, SkillLibrary } from '@/api/skillTypes'
import { t } from '@/i18n'

interface Props {
  skill:    Skill
  category: string
  library:  SkillLibrary
  busy:     boolean
}

const props = defineProps<Props>()

const confirming = defineModel<boolean>('confirming', { required: true })

const emit = defineEmits<{
  toggle:    [enabled: boolean]
  customize: []
  vault:     []
  export:    []
  remove:    []
}>()

const owned = computed<boolean>(() => props.skill.scope !== 'builtin')
const forVault = computed<boolean>(() => props.library !== null && props.skill.scope !== 'vault')

const overrides = computed<string>(() =>
  props.skill.shadows.length ? t('skills.hero.overrides', { scopes: props.skill.shadows.map((scope) => t(`skills.scopeWord.${scope}`)).join(', ') }) : '')

/**
 * Category (unless the name says it), where it lives, author, version and
 * what it overrides.
 */
const facts = computed<string>(() => [
  props.category === props.skill.name ? '' : props.category,
  t(`skills.scope.${props.skill.scope}`),
  t('skills.hero.by', { author: props.skill.author }),
  `v${props.skill.version}`,
  overrides.value,
].filter(Boolean).join(' · '))
</script>

<template>
  <header class="p-skill-hero">
    <div class="p-skill-hero__top">
      <div class="p-skill-hero__text">
        <h1>{{ skill.name }}</h1>
        <p class="p-skill-hero__summary">{{ skill.summary }}</p>
        <p class="p-skill-hero__meta">
          {{ facts }}
        </p>
      </div>

      <Transition name="p-skill-hero-swap" mode="out-in">
        <div v-if="confirming" key="confirm" class="p-skill-hero__actions">
          <span class="p-skill-hero__confirm">{{ t('skills.hero.confirm') }}</span>
          <PButton variant="ghost" :disabled="busy" @click="confirming = false">{{ t('skills.hero.keep') }}</PButton>
          <button type="button" class="p-skill-hero__danger" :disabled="busy" @click="emit('remove')">{{ t('skills.hero.confirmYes') }}</button>
        </div>

        <div v-else key="actions" class="p-skill-hero__actions">
          <label class="p-skill-hero__on">
            <PToggle :model-value="skill.enabled" :disabled="busy" :aria-label="t('skills.hero.toggle')" @update:model-value="(value: boolean) => emit('toggle', value)" />
            <span>
              {{ skill.enabled ? t('skills.hero.on') : t('skills.hero.off') }}
              <small v-if="forVault">{{ t('skills.hero.inVault') }}</small>
            </span>
          </label>
          <PMoreMenu>
            <DropdownMenuItem v-if="skill.scope === 'builtin'" :disabled="busy" @select="emit('customize')">{{ t('skills.hero.customize') }}</DropdownMenuItem>
            <DropdownMenuItem v-if="forVault" :disabled="busy" @select="emit('vault')">{{ t('skills.hero.copyToVault') }}</DropdownMenuItem>
            <DropdownMenuItem @select="emit('export')">{{ t('skills.hero.export') }}</DropdownMenuItem>
            <DropdownMenuItem v-if="owned" @select="confirming = true">{{ t('skills.hero.delete') }}</DropdownMenuItem>
          </PMoreMenu>
        </div>
      </Transition>
    </div>

    <p v-if="forVault && !skill.library_enabled" class="p-skill-hero__note">{{ t('skills.hero.offInLibrary') }}</p>

  </header>
</template>

<style scoped>
.p-skill-hero {
  display: flex;
  flex-direction: column;
  gap: 22px;
}

.p-skill-hero__top {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 24px;
}

.p-skill-hero__text {
  min-width: 0;
  max-width: 640px;
}

.p-skill-hero h1 {
  margin: 0;
  font-family: var(--font-display);
  font-size: 24px;
  font-weight: 500;
  letter-spacing: -0.02em;
  line-height: 1.15;
}

.p-skill-hero__summary {
  margin: 8px 0 0;
  font-size: 15px;
  line-height: 1.6;
  color: var(--fg-muted);
}

.p-skill-hero__meta {
  margin: 10px 0 0;
  font-size: 13px;
  color: var(--fg-faint);
}

.p-skill-hero__actions {
  display: flex;
  align-items: center;
  flex-shrink: 0;
  gap: 8px;
}

.p-skill-hero__on {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  margin-right: 6px;
  font-size: 12.5px;
  color: var(--fg-muted);
  cursor: pointer;
}

.p-skill-hero__on small {
  font-size: 11.5px;
  color: var(--fg-faint);
}

.p-skill-hero__confirm {
  max-width: 300px;
  font-size: 12px;
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-skill-hero__danger {
  height: 30px;
  padding: 0 12px;
  border-radius: var(--r-2);
  font-size: 12.5px;
  font-weight: 500;
  color: var(--on-solid);
  background: var(--danger-solid);
}

.p-skill-hero__note {
  margin: -10px 0 0;
  font-size: 12px;
  color: var(--warn);
}

.p-skill-hero-swap-enter-active,
.p-skill-hero-swap-leave-active {
  transition:
    opacity var(--dur) var(--ease),
    transform var(--dur) var(--ease-out);
}

.p-skill-hero-swap-enter-from,
.p-skill-hero-swap-leave-to {
  opacity: 0;
  transform: translateX(6px);
}

@media (max-width: 899.98px) {
  .p-skill-hero__top {
    flex-wrap: wrap;
  }
}
</style>
