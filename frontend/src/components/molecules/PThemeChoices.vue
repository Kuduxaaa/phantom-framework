<script setup lang="ts">
/**
 * Dark, Light or System as a radio group of small previews of the
 * workstation painted in that theme (System shows both halves). Applies
 * at once and is remembered on this device (`useTheme`). Used by
 * Settings → Appearance and the onboarding; `large` gives the previews
 * more height.
 */

import { computed } from 'vue'
import { useTheme } from '@/composables/useTheme'
import { t } from '@/i18n'
import type { ResolvedTheme, ThemePreference } from '@/utils/theme'

interface Props {
  label:  string
  large?: boolean
}

withDefaults(defineProps<Props>(), { large: false })

interface ThemeChoice {
  value:  ThemePreference
  title:  string
  text:   string
  halves: ResolvedTheme[]
}

const CHOICES = computed<ThemeChoice[]>(() => [
  { value: 'dark',   title: t('settings.theme.dark'),   text: t('settings.theme.darkText'),   halves: ['dark'] },
  { value: 'light',  title: t('settings.theme.light'),  text: t('settings.theme.lightText'),  halves: ['light'] },
  { value: 'system', title: t('settings.theme.system'), text: t('settings.theme.systemText'), halves: ['dark', 'light'] },
])

const { preference, setTheme } = useTheme()
</script>

<template>
  <div class="p-theme" :class="{ 'is-large': large }" role="radiogroup" :aria-label="label">
    <button
      v-for="choice in CHOICES"
      :key="choice.value"
      type="button"
      role="radio"
      class="p-theme__choice"
      :class="{ 'is-on': preference === choice.value }"
      :aria-checked="preference === choice.value"
      @click="setTheme(choice.value)"
    >
      <span class="p-theme__preview" aria-hidden="true">
        <span v-for="half in choice.halves" :key="half" class="p-theme__half" :data-theme="half">
          <span class="p-theme__rail"><i /><i /><i /></span>
          <span class="p-theme__sheet">
            <b />
            <i /><i /><i />
            <em />
          </span>
        </span>
      </span>

      <span class="p-theme__label">
        <strong>{{ choice.title }}</strong>
        <span>{{ choice.text }}</span>
      </span>
    </button>
  </div>
</template>

<style scoped>
.p-theme {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.p-theme__choice {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 8px 8px 10px;
  border-radius: var(--r-3);
  text-align: left;
  box-shadow: inset 0 0 0 1px var(--line);
  transition:
    box-shadow var(--dur-fast) var(--ease),
    background-color var(--dur-fast) var(--ease);
}

.p-theme__choice:hover {
  background: var(--hover);
}

.p-theme__choice.is-on {
  background: var(--fill-1);
  box-shadow: inset 0 0 0 1.5px var(--fg);
}

.p-theme__preview {
  display: flex;
  height: 92px;
  overflow: hidden;
  border-radius: var(--r-2);
  box-shadow: 0 0 0 1px var(--line);
}

.p-theme__half {
  flex: 1;
  display: flex;
  gap: 6px;
  padding: 6px 6px 0 0;
  background: var(--bg);
}

.p-theme__rail {
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 6px;
  width: 16px;
  padding-top: 2px;
}

.p-theme__rail i {
  width: 6px;
  height: 6px;
  border-radius: 2px;
  background: var(--fg-faint);
  opacity: 0.6;
}

.p-theme__rail i:first-child {
  background: var(--fg);
  opacity: 1;
}

.p-theme__sheet {
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding: 9px 10px;
  border-radius: var(--r-2) var(--r-2) 0 0;
  background: var(--surface);
  box-shadow: 0 0 0 1px var(--edge);
}

.p-theme__sheet b {
  width: 46%;
  height: 6px;
  border-radius: 2px;
  background: var(--fg);
}

.p-theme__sheet i {
  height: 4px;
  border-radius: 2px;
  background: var(--fill-5);
}

.p-theme__sheet i:nth-of-type(2) {
  width: 78%;
}

.p-theme__sheet i:nth-of-type(3) {
  width: 62%;
}

.p-theme__sheet em {
  width: 30%;
  height: 10px;
  margin-top: 2px;
  border-radius: var(--r-1);
  background: var(--fg);
}

.p-theme.is-large .p-theme__preview {
  height: 132px;
}

.p-theme__label {
  display: flex;
  flex-direction: column;
  gap: 1px;
  padding: 0 2px;
}

.p-theme__label strong {
  font-size: var(--t-base);
  font-weight: 500;
  color: var(--fg);
}

.p-theme__label span {
  font-size: var(--t-sm);
  color: var(--fg-subtle);
}

@media (max-width: 640px) {
  .p-theme:not(.is-large) {
    grid-template-columns: 1fr;
  }

  .p-theme.is-large {
    gap: 8px;
  }

  .p-theme.is-large .p-theme__preview {
    height: 84px;
  }

  .p-theme.is-large .p-theme__label span {
    display: none;
  }
}
</style>
