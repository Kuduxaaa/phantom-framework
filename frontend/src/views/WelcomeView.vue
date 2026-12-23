<script setup lang="ts">
/**
 * The first-run onboarding, full-screen and outside the app shell:
 * Language, Theme, First vault, Connect an agent, Done
 * (`useWelcomeFlow`). Shown while the backend reports that setup was
 * never finished, again from Settings → Appearance (`?again=1`), and in
 * a development build as a preview (`?preview=1`) that never marks
 * setup as finished.
 *
 * Enter runs the step's primary action and Escape goes one step back
 * (`utils/setup/steps.ts`). When a step (or the agent step's stage)
 * appears, focus moves to its first field marked autofocus, or to its
 * heading. Motion follows the user's reduced-motion setting.
 */

import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PChoiceList, { type Choice } from '@/components/molecules/PChoiceList.vue'
import PThemeChoices from '@/components/molecules/PThemeChoices.vue'
import PToastStack from '@/components/organisms/PToastStack.vue'
import PWelcomeAgent from '@/components/welcome/PWelcomeAgent.vue'
import PWelcomeFooter from '@/components/welcome/PWelcomeFooter.vue'
import PWelcomeRail from '@/components/welcome/PWelcomeRail.vue'
import PWelcomeSummary from '@/components/welcome/PWelcomeSummary.vue'
import PWelcomeVault from '@/components/welcome/PWelcomeVault.vue'
import { useKeybinding } from '@/composables/useKeybinding'
import { useLocale } from '@/composables/useLocale'
import { useWelcomeFlow } from '@/composables/useWelcomeFlow'
import { type Locale, t } from '@/i18n'
import { welcomeMode } from '@/utils/setup/guard'
import { enterContinues, escapeGoesBack, keyFacts, stepIndex } from '@/utils/setup/steps'

const route = useRoute()
const flow = useWelcomeFlow(welcomeMode(route.query, import.meta.env.DEV))
const { locale, options } = useLocale()

const body = ref<HTMLElement | null>(null)

const languages = computed<Choice<Locale>[]>(() => options.map((option) => ({
  value: option.value,
  title: option.label,
  text:  t(`settings.language.${option.value}`),
})))

const heading = computed<{ title: string; lead: string }>(() => {
  switch (flow.step.value) {
    case 'language':
      return { title: t('welcome.language.title'), lead: t('welcome.language.lead') }
    case 'theme':
      return { title: t('welcome.theme.title'), lead: t('welcome.theme.lead') }
    case 'vault':
      return { title: t('welcome.vault.title'), lead: flow.facts.value.vaultRequired || flow.created.value ? t('welcome.vault.lead') : t('welcome.vault.leadOptional') }
    case 'agent':
      return { title: t('welcome.agent.title'), lead: t('welcome.agent.lead') }
    default:
      return { title: t('welcome.summary.title'), lead: t('welcome.summary.lead') }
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
  if (enterContinues(keyFacts(event)) && flow.ready.value) {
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
  <div class="p-welcome">
    <PWelcomeRail :step="flow.step.value" :mode="flow.mode" :busy="flow.facts.value.busy" @visit="flow.visit" />

    <main class="p-welcome__main">
      <div ref="body" class="p-welcome__body">
        <Transition name="p-welcome-step" mode="out-in" @after-enter="focusStep">
          <section :key="flow.step.value" class="p-welcome__step" :class="`is-${flow.step.value}`" :aria-labelledby="`welcome-${flow.step.value}`">
            <header class="p-welcome__head">
              <span class="p-welcome__eyebrow">{{ String(stepIndex(flow.step.value) + 1).padStart(2, '0') }} · {{ t(`welcome.steps.${flow.step.value}`) }}</span>
              <h1 :id="`welcome-${flow.step.value}`" class="p-welcome__title" tabindex="-1">{{ heading.title }}</h1>
              <p class="p-welcome__lead">{{ heading.lead }}</p>
            </header>

            <PChoiceList v-if="flow.step.value === 'language'" v-model="locale" :choices="languages" :label="t('settings.language.label')" />
            <PThemeChoices v-else-if="flow.step.value === 'theme'" :label="t('settings.theme.title')" large />
            <PWelcomeVault v-else-if="flow.step.value === 'vault'" :form="flow.vault" :created="flow.created.value" />
            <PWelcomeAgent v-else-if="flow.step.value === 'agent'" :flow="flow" />
            <PWelcomeSummary v-else :flow="flow" />
          </section>
        </Transition>
      </div>

      <div class="p-welcome__foot" :class="{ 'is-wide': flow.step.value === 'agent' }">
        <PWelcomeFooter :flow="flow" />
      </div>
    </main>

    <PToastStack />
  </div>
</template>

<style scoped>
.p-welcome {
  display: grid;
  grid-template-columns: minmax(220px, 280px) minmax(0, 1fr);
  width: 100%;
  height: 100%;
  background: var(--bg);
  color: var(--fg);
  font-family: var(--font-sans);
  font-size: var(--t-md);
  overflow: hidden;
}

.p-welcome__main {
  display: flex;
  flex-direction: column;
  min-width: 0;
  min-height: 0;
}

.p-welcome__body {
  flex: 1;
  min-height: 0;
  overflow-y: auto;
  padding: 72px 48px 48px;
}

.p-welcome__step {
  display: flex;
  flex-direction: column;
  gap: 28px;
  max-width: 640px;
  margin: 0 auto;
}

.p-welcome__step.is-agent {
  max-width: 760px;
}

.p-welcome__head {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.p-welcome__eyebrow {
  font-weight: 400;
  font-size: 12px;
  color: var(--fg);
}

.p-welcome__title {
  margin: 0;
  font-size: var(--t-2xl);
  font-weight: 600;
  line-height: var(--lh-tight);
  letter-spacing: var(--tracking-tighter);
  color: var(--fg);
  outline: none;
}

.p-welcome__lead {
  max-width: 58ch;
  margin: 0;
  font-size: 14px;
  line-height: 1.6;
  color: var(--fg-muted);
}

.p-welcome__foot {
  padding: 0 48px;
  background: var(--bg);
}

.p-welcome__foot > * {
  max-width: 640px;
  margin: 0 auto;
}

.p-welcome__foot.is-wide > * {
  max-width: 760px;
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

@media (max-width: 1100px) {
  .p-welcome__body {
    padding: 48px 32px 32px;
  }

  .p-welcome__foot {
    padding: 0 32px;
  }
}

@media (max-width: 899.98px) {
  .p-welcome {
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: auto minmax(0, 1fr);
  }
}

@media (max-width: 639.98px) {
  .p-welcome__body {
    padding: 28px 16px 24px;
  }

  .p-welcome__step {
    gap: 20px;
  }

  .p-welcome__title {
    font-size: 22px;
  }

  .p-welcome__foot {
    padding: 0 16px;
  }
}
</style>
