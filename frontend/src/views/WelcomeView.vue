<script setup lang="ts">
/**
 * The first-run onboarding, full-screen and outside the app shell, in
 * three short steps: how it looks, what will be tested, and the model
 * that works in it (`useWelcomeFlow`). Shown while the backend reports
 * that setup was never finished, again from Settings → Appearance
 * (`?again=1`), and in a development build as a preview (`?preview=1`)
 * that never marks setup as finished.
 *
 * Enter runs the step's primary action (never the one that skips the
 * agent) and Escape goes one step back
 * (`utils/setup/steps.ts`). When a step (or the agent step's stage)
 * appears, focus moves to its first field marked autofocus, or to its
 * heading. Motion follows the user's reduced-motion setting.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PSegmented from '@/components/atoms/PSegmented.vue'
import PToriiMark from '@/components/atoms/PToriiMark.vue'
import PThemeChoices from '@/components/molecules/PThemeChoices.vue'
import PToastStack from '@/components/organisms/PToastStack.vue'
import PWelcomeAgent from '@/components/welcome/PWelcomeAgent.vue'
import PWelcomeFooter from '@/components/welcome/PWelcomeFooter.vue'
import PWelcomeVault from '@/components/welcome/PWelcomeVault.vue'
import { useKeybinding } from '@/composables/useKeybinding'
import { useLocale } from '@/composables/useLocale'
import { useWelcomeFlow } from '@/composables/useWelcomeFlow'
import { t } from '@/i18n'
import { welcomeMode } from '@/utils/setup/guard'
import { STEPS, enterContinues, escapeGoesBack, keyFacts, stepIndex } from '@/utils/setup/steps'

const route = useRoute()
const flow = useWelcomeFlow(welcomeMode(route.query, import.meta.env.DEV))
const { locale, options } = useLocale()

const body = ref<HTMLElement | null>(null)

const note = computed<string | null>(() => (flow.mode === 'first' ? null : t(`welcome.mode.${flow.mode}`)))

/**
 * The agent step's heading: the choice, the chosen provider, or the
 * external agent.
 */
const agentHeading = computed<{ title: string; lead: string }>(() => {
  if (flow.external.value) {
    return { title: t('welcome.agent.externalTitle'), lead: t('welcome.agent.externalLead') }
  }

  const preset = flow.model.form.preset.value

  return flow.model.picked.value && preset
    ? { title: t('welcome.agent.connectTitle', { name: preset.label }), lead: t('welcome.agent.connectLead') }
    : { title: t('welcome.agent.title'), lead: t('welcome.agent.lead') }
})

const heading = computed<{ title: string; lead: string }>(() => {
  switch (flow.step.value) {
    case 'look':
      return { title: t('welcome.look.title'), lead: t('welcome.look.lead') }
    case 'vault':
      return { title: t('welcome.vault.title'), lead: flow.facts.value.vaultRequired || flow.created.value ? t('welcome.vault.lead') : t('welcome.vault.leadOptional') }
    default:
      return agentHeading.value
  }
})

/**
 * Focus the step's first field marked autofocus, else its heading.
 */
async function focusStep(): Promise<void> {
  await nextTick()

  const root = body.value
  const field = root?.querySelector<HTMLElement>('[autofocus]')
  const title = root?.querySelector<HTMLElement>('.p-welcome__title')

  ;(field ?? title)?.focus({ preventScroll: true })
  root?.scrollTo({ top: 0 })
}

onMounted(focusStep)

watch(flow.agentStage, focusStep)

useKeybinding('Enter', (event) => {
  if (enterContinues(keyFacts(event)) && flow.ready.value && flow.action.value !== 'later') {
    event.preventDefault()
    void flow.primary()
  }
})

useKeybinding('Escape', (event) => {
  const facts = keyFacts(event)

  if (escapeGoesBack(facts, flow.step.value, flow.facts.value)) {
    event.preventDefault()
    flow.back()
  } else if (!facts.handled && (facts.tag === 'INPUT' || facts.tag === 'TEXTAREA')) {
    ;(event.target as HTMLElement).blur()
  }
})
</script>

<template>
  <main class="p-welcome">
    <header class="p-welcome__top">
      <PToriiMark :size="24" />
      <strong>Phantom</strong>
      <ol :aria-label="t('welcome.progress')">
        <li v-for="(key, index) in STEPS" :key="key" :class="{ 'is-past': index <= stepIndex(flow.step.value) }" :aria-current="key === flow.step.value ? 'step' : undefined">
          <button type="button" :disabled="index >= stepIndex(flow.step.value) || flow.facts.value.busy" :aria-label="t(`welcome.steps.${key}`)" :title="t(`welcome.steps.${key}`)" @click="flow.visit(key)" />
        </li>
      </ol>
    </header>

    <div ref="body" class="p-welcome__body">
      <Transition name="p-welcome-step" mode="out-in" @after-enter="focusStep">
        <section :key="flow.step.value" class="p-welcome__step" :aria-labelledby="`welcome-${flow.step.value}`">
          <header class="p-welcome__head">
            <h1 :id="`welcome-${flow.step.value}`" class="p-welcome__title" tabindex="-1">{{ heading.title }}</h1>
            <p class="p-welcome__lead">{{ heading.lead }}</p>
            <p v-if="note" class="p-welcome__note">{{ note }}</p>
          </header>

          <template v-if="flow.step.value === 'look'">
            <PThemeChoices :label="t('settings.theme.title')" large />
            <div class="p-welcome__language">
              <span>{{ t('settings.language.label') }}</span>
              <PSegmented v-model="locale" :options="options" :label="t('settings.language.label')" />
            </div>
          </template>
          <PWelcomeVault v-else-if="flow.step.value === 'vault'" :form="flow.vault" :created="flow.created.value" :sample="flow.facts.value.vaultRequired" @sample="flow.sample()" />
          <PWelcomeAgent v-else :flow="flow" />

          <PWelcomeFooter :flow="flow" />
        </section>
      </Transition>
    </div>

    <PToastStack />
  </main>
</template>

<style scoped>
.p-welcome {
  display: flex;
  flex-direction: column;
  width: 100%;
  height: 100%;
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font-sans);
  font-size: var(--t-md);
  overflow: hidden;
}

.p-welcome__top {
  flex-shrink: 0;
  display: flex;
  align-items: center;
  gap: 10px;
  height: 64px;
  padding: 0 24px;
  font-size: 14px;
}

.p-welcome__top strong {
  font-weight: 600;
}

.p-welcome__top ol {
  display: flex;
  gap: 2px;
  margin: 0 0 0 auto;
  padding: 0;
  list-style: none;
}

.p-welcome__top button {
  display: grid;
  place-items: center;
  width: 32px;
  height: 24px;
  border-radius: var(--r-1);
}

.p-welcome__top button::before {
  content: '';
  width: 24px;
  height: 3px;
  border-radius: 3px;
  background: var(--fill-5);
  transition: background-color var(--dur) var(--ease);
}

.p-welcome__top .is-past button::before {
  background: var(--fg);
}

.p-welcome__top button:focus-visible {
  outline: 2px solid var(--focus);
}

.p-welcome__body {
  flex: 1;
  display: flex;
  min-height: 0;
  overflow-y: auto;
  padding: 24px 24px 12vh;
}

.p-welcome__step {
  display: flex;
  flex-direction: column;
  gap: 32px;
  width: 100%;
  max-width: 560px;
  margin: auto;
}

.p-welcome__head {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-welcome__title {
  margin: 0;
  font-size: 30px;
  font-weight: 600;
  line-height: 1.2;
  letter-spacing: -0.035em;
  color: var(--fg);
  outline: none;
}

.p-welcome__lead,
.p-welcome__note {
  margin: 0;
  font-size: 14px;
  line-height: 1.6;
  color: var(--fg-muted);
}

.p-welcome__note {
  font-size: 12.5px;
  color: var(--fg-faint);
}

.p-welcome__language {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  font-size: 13.5px;
  font-weight: 500;
}

.p-welcome-step-enter-active,
.p-welcome-step-leave-active {
  transition:
    opacity var(--dur) var(--ease-out),
    transform var(--dur) var(--ease-out);
}

.p-welcome-step-enter-from {
  opacity: 0;
  transform: translateY(6px);
}

.p-welcome-step-leave-to {
  opacity: 0;
}

@media (prefers-reduced-motion: reduce) {
  .p-welcome-step-enter-active,
  .p-welcome-step-leave-active {
    transition: none;
  }

  .p-welcome-step-enter-from {
    transform: none;
  }
}

@media (max-width: 639.98px) {
  .p-welcome__top {
    padding: 0 16px;
  }

  .p-welcome__body {
    padding: 12px 16px 32px;
  }

  .p-welcome__step {
    gap: 24px;
    margin: 0 auto;
  }

  .p-welcome__title {
    font-size: 26px;
  }
}
</style>
