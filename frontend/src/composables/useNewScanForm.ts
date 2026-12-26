/**
 * State and submission of the new-scan form: the address to scan, whose
 * host is the target (a new one is added by itself),
 * a ready-made profile (`utils/scanProfiles.ts`), else the engines, signatures and crawl limits saved in Settings › Scans,
 * the model that researches and how far it may go (`useResearchModel.ts`), and
 * which session account it signs in as (none by default), and where it
 * runs (this workstation or an approved execution environment; a scan on
 * an environment cannot use an account).
 * Resets whenever the form opens and then fills in the saved scan
 * defaults (Settings › Scans), with the engines of the scan being run
 * again when there is one. A form that was left without starting or
 * cancelling (to connect a model, say) comes back as it was, until the page
 * is reloaded; backend refusals (an
 * out-of-scope start URL, for instance) are kept as an inline error.
 */

import { computed, onBeforeUnmount, ref, watch, type Ref } from 'vue'
import { useRouter } from 'vue-router'
import type { EngineInfo, Severity } from '@/api/types'
import { environmentsApi, proxyApi, scansApi, scopeApi, sessionProfilesApi } from '@/api/resources'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import type { ExecutionEnvironment } from '@/api/types'
import { useScansStore } from '@/stores/scans'
import { useWorkspaceStore } from '@/stores/workspace'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { Target } from '@/types'
import { defaultUrl, headerIssues, hostOfUrl, limitOf, MAX_RATE, outside, parseHeaders, scopedPort, startUrl, toInt } from '@/utils/scanForm'
import { typedAddress } from '@/utils/typedAddress'
import { DEFAULT_PROFILE, SCAN_PROFILES, profileOf, type ScanProfileId } from '@/utils/scanProfiles'
import { t } from '@/i18n'
import { useResearchModel } from './useResearchModel'

/** The limits of `schemas/scan.py`. */
const NUMBERS = {
  requests: [20, 5_000],
  minutes:  [1, 1_440],
  tokens:   [10_000, 50_000_000],
} as const

interface NewScanProps {
  open:      boolean
  targetId?: number
  url?:      string
  engines?:  string[]
}

/** The form that was left unfinished, and what it was opened for. */
let draft: { about: string; values: unknown[] } | null = null

export function useNewScanForm(props: NewScanProps, close: () => void) {
  const scans = useScansStore()
  const targets = useTargetsStore()
  const ui = useUiStore()
  const workspace = useWorkspaceStore()
  const router = useRouter()

  const research = useResearchModel()

  const url = ref<string>('')
  const selectedEngines = ref<string[]>([])
  const severities = ref<Severity[]>([])
  const tags = ref<string>('')
  const depth = ref<string>('3')
  const maxPages = ref<string>('100')
  const concurrency = ref<string>('10')
  const rate = ref<string>('')
  const timeout = ref<number>(15)
  const followRedirects = ref<boolean>(true)
  const recordHistory = ref<boolean>(true)
  const access = ref<boolean>(true)
  const requests = ref<string>(DEFAULT_PROFILE.requests)
  const minutes = ref<string>(DEFAULT_PROFILE.minutes)
  const tokens = ref<string>(DEFAULT_PROFILE.tokens)
  const unattendedChoice = ref<boolean | null>(null)
  const headers = ref<string>('')

  /**
   * Whether research sends data-changing tests without asking: as the user
   * said, else on for a model that was given everything.
   */
  const unattended = computed<boolean>({
    get: () => unattendedChoice.value ?? research.provider.value?.preset === 'full_access',
    set: (value) => {
      unattendedChoice.value = value
    },
  })

  const error = ref<string>('')
  const submitting = ref<boolean>(false)
  const environment = ref<string>('')
  const environments = ref<ExecutionEnvironment[]>([])
  const runScripts = ref<boolean>(true)
  const openMenus = ref<boolean>(false)
  const account = ref<string>('')
  const accounts = ref<SessionProfile[]>([])

  /**
   * The workspace's session accounts a scan can sign in as.
   */
  const accountOptions = computed(() => [
    { value: '', label: t('scans.create.nobody') },
    ...accounts.value.map((item) => ({ value: String(item.id), label: item.role ? `${item.name} · ${item.role}` : item.name })),
  ])

  /**
   * Fill the form with the saved scan defaults.
   */
  async function loadDefaults(): Promise<void> {
    try {
      const config = await scansApi.defaults()
      const names = available.value.map((engine) => engine.name)
      const wanted = props.engines?.length ? props.engines : config.engines
      const usable = names.length ? wanted.filter((name) => names.includes(name)) : wanted

      if (usable.length) {
        selectedEngines.value = [...usable]
      }

      severities.value = [...config.signatures.severities]
      tags.value = config.signatures.tags.join(', ')
      depth.value = String(config.crawl.depth)
      maxPages.value = String(config.crawl.max_pages)
      concurrency.value = String(config.http.concurrency)
      rate.value = String(config.http.requests_per_second ?? '')
      timeout.value = config.http.timeout
      followRedirects.value = config.http.follow_redirects
      recordHistory.value = Boolean(config.http.record_history)
      access.value = config.access?.enabled ?? true

      if (config.research) {
        requests.value = String(config.research.max_requests)
        minutes.value = String(config.research.max_minutes)
        tokens.value = String(config.research.max_tokens)
        unattendedChoice.value = config.research.unattended || null
      }
    } catch {
      return
    }
  }

  /**
   * The ready-made profile the settings amount to, if any.
   */
  const profile = computed<ScanProfileId | null>(() => profileOf({
    engines: selectedEngines.value, severities: severities.value, tags: tags.value, depth: depth.value, maxPages: maxPages.value, access: access.value,
    requests: requests.value, minutes: minutes.value, tokens: tokens.value,
  }))

  function useProfile(id: ScanProfileId): void {
    const chosen = SCAN_PROFILES.find((item) => item.id === id)!
    const names = available.value.map((engine) => engine.name)

    selectedEngines.value = names.length ? chosen.engines.filter((name) => names.includes(name)) : [...chosen.engines]
    severities.value = [...chosen.severities]
    tags.value = chosen.tags
    depth.value = chosen.depth
    maxPages.value = chosen.maxPages
    access.value = chosen.access
    requests.value = chosen.requests
    minutes.value = chosen.minutes
    tokens.value = chosen.tokens
  }

  async function loadAccounts(): Promise<void> {
    try {
      accounts.value = !workspace.ready ? [] : await sessionProfilesApi.list()
    } catch {
      accounts.value = []
    }
  }

  /**
   * Fill in the start URL: the one last scanned, else the address the
   * target was added with when it named a port, else a guess whose scheme
   * and port are then corrected from the target's last captured request
   * unless the user has typed meanwhile.
   */
  async function suggestUrl(chosen: Target | undefined): Promise<void> {
    const last = scans.items.filter((scan) => scan.target_id === chosen?.id).sort((left, right) => right.id - left.id)[0]
    const known = last?.url ?? (chosen ? typedAddress(chosen.identifier) : null)
    const guess = known ?? defaultUrl(chosen, undefined, chosen ? scopedPort(chosen.identifier, workspace.current?.scope_rules.in ?? []) : null)

    url.value = guess

    if (known || !chosen || !workspace.ready) {
      return
    }

    const [seen] = await proxyApi.flows({ host: chosen.identifier, limit: 1 }).catch(() => [])

    if (seen && url.value === guess) {
      url.value = defaultUrl(chosen, seen)
    }
  }

  watch(environment, (value) => {
    if (value) {
      account.value = ''
    }
  })

  /**
   * Where a scan can run: this workstation, or an enabled execution
   * environment.
   */
  const environmentOptions = computed(() => [
    { value: '', label: t('scans.create.here') },
    ...environments.value
      .filter((item) => item.enabled)
      .map((item) => ({ value: String(item.id), label: item.name })),
  ])

  async function loadEnvironments(): Promise<void> {
    try {
      environments.value = await environmentsApi.list()
    } catch {
      environments.value = []
    }
  }

  const available = computed<EngineInfo[]>(() => scans.engines)

  const host = computed<string>(() => hostOfUrl(url.value))

  /**
   * A limit that is no whole number would otherwise start a scan without one.
   */
  const wrongRate = computed<boolean>(() => limitOf(rate.value, MAX_RATE) === undefined)

  /**
   * Something is typed that is no address, once past the scheme.
   */
  const wrongAddress = computed<boolean>(() => host.value === '' && !/^(?:h|ht|htt|https?|https?:\/{0,2})?$/i.test(url.value.trim()))

  /**
   * What is wrong with the numbers of More options, by field, within the
   * limits the backend accepts.
   */
  const wrongNumbers = computed<Partial<Record<keyof typeof NUMBERS, string>>>(() => {
    const values = researches.value ? { requests, minutes, tokens } : {}

    return Object.fromEntries(Object.entries(values).flatMap(([name, field]) => {
      const [min, max] = NUMBERS[name as keyof typeof NUMBERS]

      return outside(field.value, min, max) ? [[name, t('scans.more.between', { min: min.toLocaleString(), max: max.toLocaleString() })]] : []
    }))
  })

  const researches = computed<boolean>(() => selectedEngines.value.includes('research') && !environment.value)

  /**
   * Research is part of the scan and there are models, but none is chosen.
   */
  const needsModel = computed<boolean>(() => researches.value && (research.loading.value || (research.models.value.length > 0 && !research.choice.value)))

  /**
   * The name the scope refuses the typed address under, or null when it is
   * in scope (or the scope is off). Set by the same check a scan start
   * makes, so the form can warn before it submits rather than after.
   */
  const scopeReason = ref<string | null>(null)
  let scopeTimer: ReturnType<typeof setTimeout> | undefined

  /**
   * Ask the backend whether the typed address is in scope, debounced, and
   * ignore a verdict the address has changed out from under.
   */
  function checkScope(): void {
    const asked = url.value.trim()

    scopeReason.value = null

    if (scopeTimer !== undefined) {
      clearTimeout(scopeTimer)
    }

    if (!workspace.current?.scope_enabled || host.value === '' || wrongAddress.value) {
      return
    }

    scopeTimer = setTimeout(async () => {
      try {
        const verdict = await scopeApi.check(asked)

        if (url.value.trim() === asked && verdict.enabled && !verdict.in_scope) {
          scopeReason.value = verdict.reason ?? asked
        }
      } catch {
        scopeReason.value = null
      }
    }, 300)
  }

  const scopeProblem = computed<string>(() => (scopeReason.value ? t('scans.create.addressOutOfScope', { name: scopeReason.value }) : ''))

  const canSubmit = computed<boolean>(() => host.value !== '' && !wrongAddress.value && !scopeReason.value && !wrongRate.value && !Object.keys(wrongNumbers.value).length && selectedEngines.value.length > 0 && !needsModel.value && !submitting.value)

  /**
   * The user has yet to agree that the chosen provider sees what the scan
   * reads.
   */
  const asksToShare = computed<boolean>(() => researches.value && research.asks.value)

  const headerCount = computed<number>(() => Object.keys(parseHeaders(headers.value)).length)

  const headerIssueCount = computed<number>(() => headerIssues(headers.value))

  /**
   * Access control is on but no account is saved to replay requests as, so
   * that stage will not run. The form warns and offers to add one.
   */
  const noAccounts = computed<boolean>(() => access.value && accounts.value.length === 0)

  /**
   * Take up an account just added in the form; the scan signs in as it
   * unless an account was already chosen.
   */
  async function onAccountAdded(): Promise<void> {
    const known = new Set(accounts.value.map((item) => item.id))

    await loadAccounts()

    const added = accounts.value.find((item) => !known.has(item.id))

    if (added && !account.value && !environment.value) {
      account.value = String(added.id)
    }
  }

  /**
   * The target of the address: the one with its host, else a new one.
   */
  async function resolveTarget(): Promise<Target> {
    const known = targets.named(host.value)

    if (known) {
      return known
    }

    await targets.load()

    return targets.named(host.value) ?? targets.create({ identifier: host.value, target_type: 'WEB' })
  }

  /**
   * Restore defaults and fill in the requested target's address, or what
   * was left unfinished.
   */
  function reset(left: unknown[] | null): void {
    const preferred = props.targetId === undefined ? undefined : targets.byId(props.targetId)

    url.value = ''

    if (left) {
      url.value = String(left[0])
    } else if (props.url) {
      url.value = props.url
    } else {
      void suggestUrl(preferred && !preferred.is_wildcard ? preferred : undefined)
    }

    useProfile(DEFAULT_PROFILE.id)
    concurrency.value = '10'
    timeout.value = 15
    followRedirects.value = true
    recordHistory.value = true
    unattendedChoice.value = null
    headers.value = ''
    error.value = ''
    environment.value = ''
    account.value = ''
    void loadEnvironments()
    void loadAccounts()
    void loadDefaults().then(() => {
      if (left && props.open) {
        restore(left)
      }
    })
    void research.load()
  }

  const typed: Ref<unknown>[] = [url, headers, account, environment, selectedEngines, severities, tags, depth, maxPages, rate, followRedirects, recordHistory, access, requests, minutes, tokens, unattendedChoice, runScripts, openMenus]

  const about = (): string => JSON.stringify([props.targetId, props.url, props.engines])

  let finished = false

  /**
   * Put an unfinished form back, once the defaults are in.
   */
  function restore(values: unknown[]): void {
    typed.forEach((field, index) => {
      field.value = values[index]
    })
  }

  function open(): void {
    const left = draft?.about === about() ? draft.values : null

    finished = false
    reset(left)
  }

  /**
   * Close the form and forget what was typed.
   */
  function cancel(): void {
    finished = true
    close()
  }

  function leave(): void {
    draft = !finished && (host.value || headers.value.trim()) ? { about: about(), values: typed.map((field) => field.value) } : null
  }

  watch(() => props.open, (shown, before) => {
    if (shown) {
      open()
    } else if (before) {
      leave()
    }
  }, { immediate: true })

  onBeforeUnmount(() => {
    if (props.open) {
      leave()
    }
  })

  watch(url, () => {
    error.value = ''
    checkScope()
  })

  watch(() => workspace.current?.scope_enabled, () => checkScope())

  async function submit(): Promise<void> {
    if (!canSubmit.value) {
      return
    }

    submitting.value = true
    error.value = ''

    try {
      if (researches.value) {
        await research.save()
      }

      const target = await resolveTarget()

      const scan = await scans.create({
        target_id: target.id,
        environment_id: environment.value ? Number(environment.value) : null,
        url: startUrl(url.value),
        config: {
          engines: selectedEngines.value,
          crawl: { depth: toInt(depth.value, 3), max_pages: toInt(maxPages.value, 100), browser: runScripts.value, menus: openMenus.value },
          signatures: {
            ids: [],
            tags: tags.value.split(',').map((tag) => tag.trim()).filter(Boolean),
            severities: severities.value,
          },
          http: {
            concurrency: toInt(concurrency.value, 10),
            requests_per_second: limitOf(rate.value, MAX_RATE) ?? null,
            timeout: timeout.value,
            follow_redirects: followRedirects.value,
            record_history:   recordHistory.value,
            headers: parseHeaders(headers.value),
            session_profile_id: account.value ? Number(account.value) : null,
          },
          access: { enabled: access.value },
          research: {
            max_requests: toInt(requests.value, 200),
            max_minutes:  toInt(minutes.value, 45),
            max_tokens:   toInt(tokens.value, 1_000_000),
            unattended:   unattended.value,
          },
        },
      })

      ui.notify(t('scans.create.queued', { id: scan.id, target: target.identifier }))
      cancel()
      await router.push(`/scans/${scan.id}`)
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : t('scans.create.failed')
    } finally {
      submitting.value = false
    }
  }

  return {
    wrongNumbers,
    url,
    wrongAddress,
    rate,
    wrongRate,
    followRedirects,
    recordHistory,
    access,
    requests,
    minutes,
    tokens,
    unattended,
    research,
    researches,
    asksToShare,
    headerCount,
    headerIssueCount,
    runScripts,
    openMenus,
    profile,
    useProfile,
    headers,
    environment,
    environmentOptions,
    account,
    accountOptions,
    noAccounts,
    host,
    onAccountAdded,
    error,
    scopeProblem,
    submitting,
    canSubmit,
    cancel,
    submit,
  }
}
