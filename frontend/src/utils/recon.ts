/**
 * How a recon run reads: the words for its steps and the facts drawn
 * from what they learned.
 */

import type { ReconCheck, ReconRun, ReconStepName, ReconSummary } from '@/api/reconTypes'

export const STEP_TITLES: Record<ReconStepName, string> = {
  dns:          'DNS and mail',
  registration: 'Registration',
  subdomains:   'Subdomains',
  archive:      'Archive',
  ports:        'Ports',
  web:          'Website',
  tls:          'TLS',
  names:        'Live names',
}

const RANK: Record<ReconCheck['severity'], number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

export interface ReconFact {
  label: string
  value: string
  hint?: string
}

function day(value: string | null | undefined): string {
  const date = value ? new Date(value) : null

  return date && !Number.isNaN(date.getTime()) ? date.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : ''
}

/**
 * The host as typed, with a port that is not the usual one.
 */
export function reconHost(run: Pick<ReconSummary, 'host' | 'port'>): string {
  if (run.port === null) {
    return run.host
  }

  return run.host.includes(':') ? `[${run.host}]:${run.port}` : `${run.host}:${run.port}`
}

/**
 * The issues, the worst first.
 */
export function reconIssues(checks: ReconCheck[]): ReconCheck[] {
  return checks.filter((check) => check.state === 'bad' || check.state === 'warn').sort((a, b) => RANK[a.severity] - RANK[b.severity])
}

/**
 * The software its pages show, each once with a version if one is known.
 */
export function reconTechnologies(run: ReconRun): { name: string; version: string | null }[] {
  const names = new Map<string, string | null>()

  for (const item of run.result.web?.pages.flatMap((page) => page.technologies) ?? []) {
    names.set(item.name, item.version ?? names.get(item.name) ?? null)
  }

  return [...names].map(([name, version]) => ({ name, version }))
}

/**
 * The host in a few facts; what was not learned is left out.
 */
export function reconFacts(run: ReconRun): ReconFact[] {
  const { dns, registration, ports, web, tls } = run.result
  const page = web?.pages.find((item) => item.title) ?? web?.pages[0]
  const secure = tls?.services[0]
  const versions = secure ? Object.entries(secure.versions).filter(([, accepted]) => accepted).map(([name]) => name.replace('TLS ', '')) : []

  const facts: ReconFact[] = [
    { label: 'Page title', value: page?.title ?? '' },
    { label: 'Answer', value: page ? String(page.status) : '', hint: page?.location ? `Redirects to ${page.location}` : undefined },
    { label: 'Address', value: ports?.address ?? dns?.records.A?.join(', ') ?? '' },
    { label: 'Open ports', value: ports ? ports.open.map((item) => item.port).join(', ') || 'None' : '' },
    { label: 'Certificate', value: secure ? [secure.issuer, `until ${day(secure.not_after)}`].filter(Boolean).join(', ') : '' },
    { label: 'TLS versions', value: versions.join(', ') },
    { label: 'Registrar', value: registration?.registrar ?? '' },
    { label: 'Registered', value: day(registration?.registered) },
    { label: 'Registration ends', value: day(registration?.expires) },
  ]

  return facts.filter((fact) => fact.value)
}
