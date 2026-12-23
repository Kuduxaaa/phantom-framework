/**
 * Grant matrix helpers: labels, toggling an action, matching a preset and
 * a short summary for lists. Labels follow the interface language. Grants are `{resource: [actions]}`, the same
 * shape the backend stores; only applicable actions can be granted.
 */

import type { Grants, Preset } from '@/api/connectionsTypes'
import { type MessageKey, t, tn } from '@/i18n'

export const RESOURCES = [
  'vault_meta', 'http_evidence', 'notes', 'files', 'skills', 'findings', 'payloads',
  'payloads_global', 'reports', 'workspace', 'sensitive', 'testing', 'bridge',
] as const

export const ACTIONS = ['read', 'create', 'update', 'delete', 'export', 'execute'] as const

export type ResourceKey = (typeof RESOURCES)[number]

export type ActionKey = (typeof ACTIONS)[number]

/**
 * The label and hint of each resource, translated whenever read.
 */
export const RESOURCE_LABELS = Object.fromEntries(RESOURCES.map((resource) => [resource, {
  get label(): string {
    return t(`connections.grants.resources.${resource}.label`)
  },

  get hint(): string {
    return t(`connections.grants.resources.${resource}.hint`)
  },
}])) as Record<ResourceKey, { label: string; hint: string }>

const CELL_KEYS: Record<string, MessageKey> = {
  'bridge.execute':       'connections.grants.cells.bridgeExecute',
  'vault_meta.create':    'connections.grants.cells.vaultMetaCreate',
  'vault_meta.update':    'connections.grants.cells.vaultMetaUpdate',
  'vault_meta.delete':    'connections.grants.cells.vaultMetaDelete',
  'http_evidence.delete': 'connections.grants.cells.httpEvidenceDelete',
  'reports.update':       'connections.grants.cells.reportsUpdate',
  'reports.export':       'connections.grants.cells.reportsExport',
}

const PRESET_KEYS = ['read_only', 'research_assistant', 'testing_partner', 'report_drafting', 'full_access'] as const

type PresetKey = (typeof PRESET_KEYS)[number]

/**
 * The name of an action in the active language.
 */
export function actionLabel(action: string): string {
  return (ACTIONS as readonly string[]).includes(action) ? t(`connections.grants.actions.${action as ActionKey}`) : action
}

/**
 * The accessible name of one matrix cell.
 */
export function cellLabel(resource: ResourceKey, action: string): string {
  const key = CELL_KEYS[`${resource}.${action}`]

  return key ? t(key) : t('connections.grants.cell', { resource: RESOURCE_LABELS[resource].label, action: actionLabel(action) })
}

/**
 * Whether a preset key has a translation; the backend's text is used otherwise.
 */
function knownPreset(key: string): key is PresetKey {
  return (PRESET_KEYS as readonly string[]).includes(key)
}

/**
 * The name of a permission preset in the active language.
 */
export function presetLabel(preset: Preset): string {
  return knownPreset(preset.key) ? t(`connections.grants.presets.${preset.key}.label`) : preset.label
}

/**
 * What a permission preset is for, in the active language.
 */
export function presetDescription(preset: Preset): string {
  return knownPreset(preset.key) ? t(`connections.grants.presets.${preset.key}.description`) : preset.description
}

/**
 * Normalised copy: resources and actions in canonical order, empty
 * resources dropped.
 */
export function normalize(grants: Grants): Grants {
  const result: Grants = {}

  for (const resource of RESOURCES) {
    const actions = ACTIONS.filter((action) => grants[resource]?.includes(action))

    if (actions.length) {
      result[resource] = [...actions]
    }
  }

  return result
}

/**
 * Whether a grant set allows an action on a resource.
 */
export function allows(grants: Grants, resource: string, action: string): boolean {
  return grants[resource]?.includes(action) ?? false
}

/**
 * Grants with one action switched on or off. Granting a change also
 * grants `read` (a write you cannot see makes no sense); removing `read`
 * removes every action on that resource.
 */
export function toggle(grants: Grants, applicable: Grants, resource: string, action: string): Grants {
  if (!applicable[resource]?.includes(action)) {
    return normalize(grants)
  }

  const current = new Set(grants[resource] ?? [])

  if (current.has(action)) {
    if (action === 'read') {
      current.clear()
    } else {
      current.delete(action)
    }
  } else {
    current.add(action)

    if (applicable[resource].includes('read')) {
      current.add('read')
    }
  }

  return normalize({ ...grants, [resource]: [...current] })
}

/**
 * Whether two grant sets allow the same actions.
 */
export function sameGrants(left: Grants, right: Grants): boolean {
  return JSON.stringify(normalize(left)) === JSON.stringify(normalize(right))
}

/**
 * The preset whose grants equal these, if any.
 */
export function matchPreset(grants: Grants, presets: Preset[]): Preset | null {
  return presets.find((preset) => sameGrants(preset.grants, grants)) ?? null
}

/**
 * A short description: the preset name, else "Custom" with counts and
 * the notable grants (testing, secrets, deletes).
 */
export function summarize(grants: Grants, presets: Preset[]): string {
  const preset = matchPreset(grants, presets)

  if (preset) {
    return presetLabel(preset)
  }

  const normal = normalize(grants)
  const count = Object.values(normal).reduce((total, actions) => total + actions.length, 0)

  if (!count) {
    return t('connections.grants.summary.noAccess')
  }

  const notable = [
    allows(normal, 'testing', 'execute') ? t('connections.grants.summary.testing') : '',
    allows(normal, 'sensitive', 'read') ? t('connections.grants.summary.secrets') : '',
    Object.values(normal).some((actions) => actions.includes('delete')) ? t('connections.grants.summary.deletes') : '',
  ].filter(Boolean)

  return notable.length
    ? tn('connections.grants.summary.customNotable', count, { notable: notable.join(', ') })
    : tn('connections.grants.summary.custom', count)
}
