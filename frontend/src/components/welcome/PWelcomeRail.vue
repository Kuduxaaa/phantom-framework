<script setup lang="ts">
/**
 * The left rail of the onboarding: the torii mark and name, the steps
 * as a progress list (passed steps can be revisited, later ones are
 * shown but not reachable yet) and, in a preview or a repeated setup,
 * a short note on what that means.
 */

import { computed } from 'vue'
import PIcon from '@/components/atoms/PIcon.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import { t } from '@/i18n'
import type { WelcomeMode } from '@/utils/setup/guard'
import { STEPS, type StepKey, stepIndex } from '@/utils/setup/steps'

interface Props {
  step: StepKey
  mode: WelcomeMode
  busy: boolean
}

const props = defineProps<Props>()

const emit = defineEmits<{ visit: [step: StepKey] }>()

const current = computed<number>(() => stepIndex(props.step))

const note = computed<string | null>(() => {
  if (props.mode === 'preview') {
    return t('welcome.mode.preview')
  }

  return props.mode === 'again' ? t('welcome.mode.again') : null
})
</script>

<template>
  <aside class="p-welcome-rail">
    <div class="p-welcome-rail__brand">
      <PToriiMark :size="26" />
      <div>
        <strong>Phantom</strong>
        <span class="p-welcome-rail__tagline">{{ t('welcome.tagline') }}</span>
      </div>
    </div>

    <nav class="p-welcome-rail__nav" :aria-label="t('welcome.progress')">
      <ol>
        <li
          v-for="(key, index) in STEPS"
          :key="key"
          :class="{ 'is-done': index < current, 'is-current': index === current }"
        >
          <button
            v-if="index < current"
            type="button"
            class="p-welcome-rail__step"
            :disabled="busy"
            @click="emit('visit', key)"
          >
            <span class="p-welcome-rail__dot"><PIcon name="check" :size="12" /></span>
            <span class="p-welcome-rail__label">{{ t(`welcome.steps.${key}`) }}</span>
            <span class="sr-only">{{ t('welcome.done') }}</span>
          </button>

          <span v-else class="p-welcome-rail__step" :aria-current="index === current ? 'step' : undefined">
            <span class="p-welcome-rail__dot">{{ index + 1 }}</span>
            <span class="p-welcome-rail__label">{{ t(`welcome.steps.${key}`) }}</span>
          </span>
        </li>
      </ol>
    </nav>

    <div class="p-welcome-rail__foot">
      <span class="p-welcome-rail__count">{{ t('welcome.stepOf', { current: current + 1, total: STEPS.length }) }}</span>
      <p v-if="note" class="p-welcome-rail__mode">{{ note }}</p>
    </div>
  </aside>
</template>

<style scoped>
.p-welcome-rail {
  display: flex;
  flex-direction: column;
  gap: 40px;
  padding: 36px 24px 28px 28px;
  background: var(--bg-sunken);
  box-shadow: inset -1px 0 0 var(--line-soft);
  min-height: 0;
  overflow-y: auto;
}

.p-welcome-rail__brand {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.p-welcome-rail__brand div {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding-top: 2px;
}

.p-welcome-rail__brand strong {
  font-size: var(--t-lg);
  font-weight: 500;
  letter-spacing: var(--tracking-tight);
  color: var(--fg);
}

.p-welcome-rail__brand span {
  font-size: var(--t-sm);
  line-height: 1.45;
  color: var(--fg-subtle);
}

.p-welcome-rail__nav ol {
  display: flex;
  flex-direction: column;
  gap: 2px;
  margin: 0;
  padding: 0;
  list-style: none;
}

.p-welcome-rail__step {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  height: 36px;
  padding: 0 10px 0 6px;
  border-radius: var(--r-2);
  font-size: var(--t-base);
  color: var(--fg-faint);
  text-align: left;
}

button.p-welcome-rail__step {
  color: var(--fg-muted);
  transition: background-color var(--dur-fast) var(--ease);
}

button.p-welcome-rail__step:hover:not(:disabled) {
  background: var(--hover);
}

.is-current .p-welcome-rail__step {
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
  color: var(--fg);
  font-weight: 500;
}

.p-welcome-rail__dot {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex: none;
  width: 22px;
  height: 22px;
  border-radius: var(--r-full);
  font-family: var(--font-sans);
  font-variant-numeric: tabular-nums;
  font-size: 11px;
  box-shadow: inset 0 0 0 1px var(--line-strong);
}

.is-done .p-welcome-rail__dot {
  background: var(--accent-soft);
  box-shadow: inset 0 0 0 1px var(--accent-strong);
  color: var(--fg);
}

.is-current .p-welcome-rail__dot {
  background: var(--fg);
  box-shadow: none;
  color: var(--bg);
}

.p-welcome-rail__foot {
  display: flex;
  flex-direction: column;
  gap: 10px;
  margin-top: auto;
}

.p-welcome-rail__count {
  font-family: var(--font-sans);
  font-variant-numeric: tabular-nums;
  font-size: 12px;
  color: var(--fg-faint);
}

.p-welcome-rail__mode {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--r-2);
  background: var(--surface);
  box-shadow: inset 0 0 0 1px var(--line);
  font-size: var(--t-sm);
  line-height: 1.5;
  color: var(--fg-muted);
}

@media (max-width: 899.98px) {
  .p-welcome-rail {
    display: grid;
    grid-template-columns: auto minmax(0, 1fr);
    align-items: center;
    gap: 12px 16px;
    padding: 12px 16px;
    box-shadow: inset 0 -1px 0 var(--line-soft);
    overflow: visible;
  }

  .p-welcome-rail__brand {
    align-items: center;
    gap: 8px;
  }

  .p-welcome-rail__brand div {
    padding-top: 0;
  }

  .p-welcome-rail__brand strong {
    font-size: var(--t-md);
  }

  .p-welcome-rail__tagline {
    display: none;
  }

  .p-welcome-rail__nav ol {
    flex-direction: row;
    justify-content: flex-end;
    gap: 4px;
  }

  .p-welcome-rail__step {
    width: auto;
    height: 30px;
    padding: 0 4px;
    gap: 8px;
  }

  .is-current .p-welcome-rail__step {
    padding: 0 10px 0 4px;
    border-radius: var(--r-full);
  }

  li:not(.is-current) .p-welcome-rail__label {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
    white-space: nowrap;
  }

  .is-current .p-welcome-rail__label {
    font-size: var(--t-sm);
    white-space: nowrap;
  }

  .p-welcome-rail__foot {
    grid-column: 1 / -1;
    margin-top: 0;
  }

  .p-welcome-rail__count {
    display: none;
  }

  .p-welcome-rail__mode {
    padding: 8px 10px;
  }

  .p-welcome-rail__foot:not(:has(.p-welcome-rail__mode)) {
    display: none;
  }
}

@media (max-width: 519.98px) {
  .is-current .p-welcome-rail__label {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip: rect(0 0 0 0);
  }

  .is-current .p-welcome-rail__step {
    padding: 0 4px;
  }
}
</style>
