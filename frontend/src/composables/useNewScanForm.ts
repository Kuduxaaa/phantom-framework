/**
 * State and submission of the new-scan form: the address to scan, whose
 * host is the target (a new one is added by itself),
 * a ready-made profile (`utils/scanProfiles.ts`) or engines, signature severities and tags, crawl and HTTP settings, and
 * which session account it signs in as (none by default), and where it
 * runs (this workstation or an approved execution environment; a scan on
 * an environment cannot use an account).
 * Resets whenever the form opens and then fills in the saved scan
 * defaults (Settings › Scans), with the engines of the scan being run
 * again when there is one; backend refusals (an
 * out-of-scope start URL, for instance) are kept as an inline error.
 */

import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import type { EngineInfo, Severity } from '@/api/types'
import { environmentsApi, proxyApi, scansApi, sessionProfilesApi } from '@/api/resources'
import type { SessionProfile } from '@/api/sessionProfileTypes'
import type { ExecutionEnvironment } from '@/api/types'
import { useScansStore } from '@/stores/scans'
import { useVaultsStore } from '@/stores/vaults'
import { useTargetsStore } from '@/stores/targets'
import { useUiStore } from '@/stores/ui'
import type { Target } from '@/types'
import { defaultUrl, hostOfUrl, parseHeaders, scopedPort, startUrl, toInt } from '@/utils/scanForm'
import { SCAN_PROFILES, profileOf, type ScanProfileId } from '@/utils/scanProfiles'

interface NewScanProps {
  open:      boolean
  targetId?: number
  engines?:  string[]
}

export function useNewScanForm(props: NewScanProps, close: () => void) {
  const scans = useScansStore()
  const targets = useTargetsStore()
  const ui = useUiStore()
  const vaults = useVaultsStore()
  const router = useRouter()

  const DEFAULT_ENGINES = ['crawler', 'signature']
  const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

  const url = ref<string>('')
  const selectedEngines = ref<string[]>([])
  const severities = ref<Severity[]>([])
  const tags = ref<string>('')
  const depth = ref<string>('3')
  const maxPages = ref<string>('100')
  const concurrency = ref<string>('10')
  const timeout = ref<number>(15)
  const followRedirects = ref<boolean>(false)
  const recordHistory = ref<boolean>(false)
  const access = ref<boolean>(true)
  const headers = ref<string>('')
  const error = ref<string>('')
  const submitting = ref<boolean>(false)
  const environment = ref<string>('')
  const environments = ref<ExecutionEnvironment[]>([])
  const runScripts = ref<boolean>(true)
  const account = ref<string>('')
  const accounts = ref<SessionProfile[]>([])

  /**
   * The vault's session accounts a scan can sign in as.
   */
  const accountOptions = computed(() => [
    { value: '', label: 'No account' },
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
      timeout.value = config.http.timeout
      followRedirects.value = config.http.follow_redirects
      recordHistory.value = Boolean(config.http.record_history)
      access.value = config.access?.enabled ?? true
    } catch {
      return
    }
  }

  /**
   * The ready-made profile the settings amount to, if any.
   */
  const profile = computed<ScanProfileId | null>(() => profileOf({
    engines: selectedEngines.value, severities: severities.value, tags: tags.value, depth: depth.value, maxPages: maxPages.value, access: access.value,
  }))

  function useProfile(id: ScanProfileId): void {
    const chosen = SCAN_PROFILES.find((item) => item.id === id)!

    selectedEngines.value = [...chosen.engines]
    severities.value = [...chosen.severities]
    tags.value = chosen.tags
    depth.value = chosen.depth
    maxPages.value = chosen.maxPages
    access.value = chosen.access
  }

  async function loadAccounts(): Promise<void> {
    try {
      accounts.value = vaults.activeId === null ? [] : await sessionProfilesApi.list(vaults.activeId)
    } catch {
      accounts.value = []
    }
  }

  /**
   * Fill in the start URL: the one last scanned, else a guess whose scheme
   * and port are then corrected from the target's last captured request
   * unless the user has typed meanwhile.
   */
  async function suggestUrl(chosen: Target | undefined): Promise<void> {
    const last = scans.items.filter((scan) => scan.target_id === chosen?.id).sort((left, right) => right.id - left.id)[0]
    const guess = last?.url ?? defaultUrl(chosen, undefined, chosen ? scopedPort(chosen.identifier, vaults.active?.scope_rules.in ?? []) : null)

    url.value = guess

    if (last || !chosen || vaults.activeId === null) {
      return
    }

    const [seen] = await proxyApi.flows(vaults.activeId, { host: chosen.identifier, limit: 1 }).catch(() => [])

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
   * environment approved for the active vault.
   */
  const environmentOptions = computed(() => [
    { value: '', label: 'This workstation' },
    ...environments.value
      .filter((item) => item.enabled && vaults.activeId !== null && item.vault_ids.includes(vaults.activeId))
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

  const canSubmit = computed<boolean>(() => host.value !== '' && selectedEngines.value.length > 0 && !submitting.value)

  /**
   * Access control is on but no account is saved to replay requests as, so
   * that stage will not run. The form warns and points to where accounts
   * are added.
   */
  const noAccounts = computed<boolean>(() => access.value && accounts.value.length === 0)

  /**
   * Leave the form for the Access check tool, where accounts are added.
   */
  function goAddAccounts(): void {
    close()
    void router.push({ path: '/proxy', query: { tool: 'access' } })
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
   * Restore defaults and fill in the requested target's address.
   */
  function reset(): void {
    const preferred = props.targetId === undefined ? undefined : targets.byId(props.targetId)

    const names = available.value.map((e) => e.name)

    url.value = ''
    void suggestUrl(preferred && !preferred.is_wildcard ? preferred : undefined)
    selectedEngines.value = names.length ? DEFAULT_ENGINES.filter((name) => names.includes(name)) : [...DEFAULT_ENGINES]
    severities.value = []
    tags.value = ''
    depth.value = '3'
    maxPages.value = '100'
    concurrency.value = '10'
    timeout.value = 15
    followRedirects.value = false
    recordHistory.value = false
    access.value = true
    headers.value = ''
    error.value = ''
    environment.value = ''
    account.value = ''
    void loadEnvironments()
    void loadAccounts()
    void loadDefaults()
  }

  watch(
    () => props.open,
    (open) => {
      if (open) {
        reset()
      }
    },
    { immediate: true },
  )

  watch(url, () => {
    error.value = ''
  })

  async function submit(): Promise<void> {
    if (!canSubmit.value) {
      return
    }

    submitting.value = true
    error.value = ''

    try {
      const target = await resolveTarget()

      const scan = await scans.create({
        target_id: target.id,
        environment_id: environment.value ? Number(environment.value) : null,
        url: startUrl(url.value),
        config: {
          engines: selectedEngines.value,
          crawl: { depth: toInt(depth.value, 3), max_pages: toInt(maxPages.value, 100), browser: runScripts.value },
          signatures: {
            ids: [],
            tags: tags.value.split(',').map((tag) => tag.trim()).filter(Boolean),
            severities: severities.value,
          },
          http: {
            concurrency: toInt(concurrency.value, 10),
            timeout: timeout.value,
            follow_redirects: followRedirects.value,
            record_history:   recordHistory.value,
            headers: parseHeaders(headers.value),
            session_profile_id: account.value ? Number(account.value) : null,
          },
          access: { enabled: access.value },
        },
      })

      ui.notify(`Scan #${scan.id} queued for ${target.identifier}`)
      close()
      await router.push(`/scans/${scan.id}`)
    } catch (failure) {
      error.value = failure instanceof Error ? failure.message : 'Could not start the scan'
    } finally {
      submitting.value = false
    }
  }

  return {
    SEVERITIES,
    url,
    selectedEngines,
    severities,
    tags,
    depth,
    maxPages,
    concurrency,
    followRedirects,
    recordHistory,
    access,
    runScripts,
    profile,
    useProfile,
    headers,
    environment,
    environmentOptions,
    account,
    accountOptions,
    noAccounts,
    goAddAccounts,
    error,
    submitting,
    available,
    canSubmit,
    close,
    submit,
  }
}
