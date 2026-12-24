/**
 * State and submission of the new-scan form: target and start URL,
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
import { defaultUrl, parseHeaders, scopedPort, toInt } from '@/utils/scanForm'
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

  const targetId = ref<string>('')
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

    if (seen && url.value === guess && target.value?.id === chosen.id) {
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

  const scannable = computed<Target[]>(() => targets.items.filter((t) => !t.is_wildcard))

  const targetOptions = computed(() =>
    scannable.value.map((t) => ({ value: String(t.id), label: t.identifier })),
  )

  const target = computed<Target | undefined>(() => scannable.value.find((t) => String(t.id) === targetId.value))

  const canSubmit = computed<boolean>(
    () => !!target.value && url.value.trim() !== '' && selectedEngines.value.length > 0 && !submitting.value,
  )

  /**
   * Restore defaults and preselect the requested (or active) target.
   */
  function reset(): void {
    const preferred =
      scannable.value.find((t) => t.id === props.targetId) ??
      scannable.value.find((t) => t.id === targets.activeId) ??
      scannable.value[0]

    const names = available.value.map((e) => e.name)

    targetId.value = preferred ? String(preferred.id) : ''
    void suggestUrl(preferred)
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

  watch(
    () => scannable.value.length,
    () => {
      if (!target.value && scannable.value[0]) {
        targetId.value = String(scannable.value[0].id)
      }
    },
  )

  watch(targetId, () => {
    void suggestUrl(target.value)
    error.value = ''
  })

  async function submit(): Promise<void> {
    if (!canSubmit.value || !target.value) {
      return
    }

    submitting.value = true
    error.value = ''

    try {
      const scan = await scans.create({
        target_id: target.value.id,
        environment_id: environment.value ? Number(environment.value) : null,
        url: url.value.trim(),
        config: {
          engines: selectedEngines.value,
          crawl: { depth: toInt(depth.value, 3), max_pages: toInt(maxPages.value, 100) },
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

      ui.notify(`Scan #${scan.id} queued for ${target.value.identifier}`)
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
    targetId,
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
    profile,
    useProfile,
    headers,
    environment,
    environmentOptions,
    account,
    accountOptions,
    error,
    submitting,
    available,
    scannable,
    targetOptions,
    target,
    canSubmit,
    close,
    submit,
  }
}
