/**
 * The state of the first-run onboarding: the current step, what will be
 * tested (`useVaultForm`), and who works in it: a model Phantom calls
 * (`useModelConnect`) or an external agent with a token (`useBridgeFlow`,
 * the same flow as Settings → AI & Agents → Add connection → Bridge).
 *
 * Each is a real backend object, created only when the user asks for it;
 * language and theme apply as soon as they are picked. The domain also
 * becomes the first target. An issued token stays in memory until the
 * onboarding closes. The agent step is the last: connecting a model, or
 * skipping, marks setup as complete (not in a development preview) and
 * opens the app. Step rules live in `utils/setup/steps.ts`.
 */

import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { targetsApi, vaultsApi } from '@/api/resources'
import type { TokenIssued } from '@/api/connectionsTypes'
import type { Vault } from '@/types'
import type { BridgeClient } from '@/composables/useAiComposer'
import { useBridgeFlow } from '@/composables/useBridgeFlow'
import { useModelConnect } from '@/composables/useModelConnect'
import { useVaultForm } from '@/composables/useVaultForm'
import { t } from '@/i18n'
import { useProvidersStore } from '@/stores/providers'
import { useSetupStore } from '@/stores/setup'
import { useVaultsStore } from '@/stores/vaults'
import type { WelcomeMode } from '@/utils/setup/guard'
import {
  type AgentStage, type FlowFacts, type PrimaryAction, type StepKey,
  canGoBack, canRunPrimary, nextStep, previousStep, primaryAction, stepIndex, vaultRequired,
} from '@/utils/setup/steps'

export interface IssuedAgent {
  issued: TokenIssued
  client: BridgeClient
}

export function useWelcomeFlow(mode: WelcomeMode) {
  const router = useRouter()
  const setup = useSetupStore()
  const vaults = useVaultsStore()

  const vault = useVaultForm()
  const bridge = useBridgeFlow()
  const model = useModelConnect()
  const providers = useProvidersStore()

  const step = ref<StepKey>('look')
  const existing = ref<number>(setup.state?.vaults ?? 0)
  const created = ref<Vault | null>(null)
  const agent = ref<IssuedAgent | null>(null)
  const external = ref<boolean>(false)
  const opening = ref<boolean>(false)
  const error = ref<string | null>(null)

  const agentStage = computed<AgentStage>(() => {
    if (agent.value) {
      return 'issued'
    }

    if (external.value) {
      return bridge.client.value ? 'token' : 'clients'
    }

    if (model.picked.value) {
      return 'model'
    }

    return providers.items.length ? 'connected' : 'pick'
  })

  const facts = computed<FlowFacts>(() => ({
    vaultRequired: vaultRequired(mode, existing.value) && created.value === null,
    vaultCreated:  created.value !== null,
    vaultDraft:    vault.touched.value,
    vaultValid:    vault.valid.value,
    agentStage:    agentStage.value,
    modelReady:    model.ready.value,
    tokenValid:    bridge.form.problem.value === null,
    busy:          vault.submitting.value || bridge.saving.value || model.saving.value || opening.value,
  }))

  const action = computed<PrimaryAction>(() => primaryAction(step.value, facts.value))
  const ready = computed<boolean>(() => canRunPrimary(step.value, facts.value))
  const backable = computed<boolean>(() => canGoBack(step.value, facts.value))

  /**
   * Move to the step after this one.
   */
  function advance(): void {
    error.value = null
    step.value = nextStep(step.value)
  }

  /**
   * One step back; inside the agent step, to the choice before first.
   */
  function back(): void {
    if (!backable.value) {
      return
    }

    error.value = null

    if (step.value === 'agent' && agentStage.value === 'model') {
      model.clear()

      return
    }

    if (step.value === 'agent' && agentStage.value === 'token') {
      bridge.clear()

      return
    }

    if (step.value === 'agent' && agentStage.value === 'clients') {
      external.value = false

      return
    }

    step.value = previousStep(step.value) ?? step.value
  }

  /**
   * Mark setup as finished (not in a preview) and open the app.
   */
  async function finish(): Promise<void> {
    opening.value = true
    error.value = null

    try {
      if (mode !== 'preview') {
        await setup.complete()
      }

      await router.replace('/')
    } catch (failure) {
      error.value = t('welcome.failed', { error: failure instanceof Error ? failure.message : String(failure) })
    } finally {
      opening.value = false
    }
  }

  /**
   * Fill an empty workstation with the sample research instead of a
   * domain, and go on.
   */
  async function sample(): Promise<void> {
    if (facts.value.busy) {
      return
    }

    opening.value = true
    error.value = null

    try {
      const made = await vaultsApi.sample()

      await vaults.load()
      vaults.setActive(made.id)
      created.value = vaults.active ?? null
      advance()
    } catch (failure) {
      error.value = t('welcome.failed', { error: failure instanceof Error ? failure.message : String(failure) })
    } finally {
      opening.value = false
    }
  }

  /**
   * Run the footer's primary action.
   */
  async function primary(): Promise<void> {
    if (!ready.value) {
      return
    }

    const current = action.value

    if (current === 'createVault') {
      const made = await vault.submit()

      if (made) {
        created.value = made
        await targetsApi.create(made.id, { identifier: vault.targetDomain.value.trim(), target_type: 'web', description: null }).catch(() => undefined)
        advance()
      }

      return
    }

    if (current === 'createToken') {
      const client = bridge.client.value ?? 'claude_code'
      const issued = await bridge.submit()

      if (issued) {
        agent.value = { issued, client }
      }

      return
    }

    if (current === 'connect') {
      if (await model.submit()) {
        await finish()
      }

      return
    }

    if (current === 'open' || current === 'later') {
      await finish()

      return
    }

    advance()
  }

  /**
   * Jump to a step already passed (from the progress rail).
   */
  function visit(target: StepKey): void {
    if (!facts.value.busy && stepIndex(target) < stepIndex(step.value)) {
      error.value = null
      step.value = target
    }
  }

  return { mode, step, vault, bridge, model, external, created, agent, opening, error, facts, action, ready, backable, agentStage, back, finish, primary, sample, visit }
}

export type WelcomeFlow = ReturnType<typeof useWelcomeFlow>
