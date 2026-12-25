/**
 * Tool names in plain words for the conversation: `workspace_get` → "Read
 * workspace", `note_list` → "List notes", an icon by what the tool does, and
 * a short target from its arguments ("request #812").
 */

import type { IconName } from '@/components/icons/icon-paths'
import { activeLocale, t } from '@/i18n'

type Verb = 'read' | 'list' | 'search' | 'create' | 'add' | 'update' | 'set' | 'delete' | 'remove' | 'send' | 'run' | 'start' | 'stop' | 'export' | 'import'

type Noun = 'flow' | 'flows' | 'workspace' | 'note' | 'asset' | 'finding' | 'report' | 'scan' | 'workflow'

type NounForm = 'target' | 'of' | 'many'

const VERBS: Record<string, Verb> = {
  get:     'read',
  read:    'read',
  show:    'read',
  list:    'list',
  search:  'search',
  find:    'search',
  query:   'search',
  create:  'create',
  add:     'add',
  update:  'update',
  set:     'set',
  delete:  'delete',
  remove:  'remove',
  send:    'send',
  run:     'run',
  start:   'start',
  stop:    'stop',
  export:  'export',
  import:  'import',
}

const NOUNS: Noun[] = ['flow', 'flows', 'workspace', 'note', 'asset', 'finding', 'report', 'scan', 'workflow']

const ICONS: Record<Verb, IconName> = {
  read:   'eye',
  list:   'layers',
  search: 'search',
  create: 'plus',
  add:    'plus',
  update: 'refresh',
  set:    'refresh',
  delete: 'trash',
  remove: 'trash',
  send:   'send',
  run:    'play',
  start:  'play',
  stop:   'stop',
  export: 'download',
  import: 'upload',
}

const TARGET_KEYS = ['query', 'q', 'name', 'title', 'url', 'path', 'host', 'pattern']

function plural(noun: string): string {
  return noun.endsWith('s') ? noun : `${noun}s`
}

function isNoun(part: string): part is Noun {
  return (NOUNS as string[]).includes(part)
}

/**
 * A name part as a noun in the given form; a part that is not a known
 * noun stays as it is (an English plural adds "s" for a list).
 */
function noun(part: string, form: NounForm): string {
  if (isNoun(part)) {
    return t(`agent.tools.nouns.${part}.${form}`)
  }

  return form === 'many' && activeLocale() === 'en' ? plural(part) : part
}

/**
 * The verb of a tool name, when it has one.
 */
function verbOf(name: string): { verb: Verb; rest: string[] } | null {
  const parts = name.split(/[_.]/).filter(Boolean)
  const index = parts.findIndex((part) => part in VERBS)

  return index < 0 ? null : { verb: VERBS[parts[index]!]!, rest: parts.filter((_, at) => at !== index) }
}

/**
 * Names whose plain words the verb/noun rule would not get right: team
 * functions and calling one of the user's agents.
 */
const NAMED: Record<string, { label: string; icon: IconName }> = {
  agent_call:            { label: 'Call agent', icon: 'agent' },
  jwt_check:             { label: 'Check token', icon: 'key' },
  team_assign:           { label: 'Hand out tasks', icon: 'agent' },
  team_board:            { label: 'Read the board', icon: 'layers' },
  claim_submit:          { label: 'Hand in a claim', icon: 'bug' },
  claim_verdict:         { label: 'Decide on a claim', icon: 'shield' },
  team_message:          { label: 'Message the team', icon: 'compose' },
  team_ask:              { label: 'Ask a teammate', icon: 'agent' },
  flow_replay:           { label: 'Send request', icon: 'send' },
  flow_clear:            { label: 'Clear captured traffic', icon: 'trash' },
  flow_prune_apply:      { label: 'Delete old traffic', icon: 'trash' },
  browser_open:          { label: 'Open the browser', icon: 'globe' },
  browser_act:           { label: 'Act in the browser', icon: 'globe' },
  browser_prove:         { label: 'Prove in the browser', icon: 'globe' },
  attack_pause:          { label: 'Pause attack', icon: 'stop' },
  attack_cancel:         { label: 'Cancel attack', icon: 'stop' },
  scan_pause:            { label: 'Pause scan', icon: 'stop' },
  scan_resume:           { label: 'Resume scan', icon: 'play' },
  scan_cancel:           { label: 'Cancel scan', icon: 'stop' },
  scan_steer:            { label: 'Redirect scan', icon: 'play' },
  intercept_drop:        { label: 'Drop held request', icon: 'trash' },
  intercept_forward:     { label: 'Forward held request', icon: 'send' },
  intercept_release_all: { label: 'Release held requests', icon: 'send' },
  scope_exclude:         { label: 'Exclude from scope', icon: 'shield' },
  file_write:            { label: 'Write file', icon: 'compose' },
  finding_request_link:  { label: 'Link request to finding', icon: 'bug' },
  observation_record:    { label: 'Record observation', icon: 'compose' },
}

/**
 * A tool name in words: `workspace_get` → "Read workspace", `note_list` → "List
 * notes"; an unknown shape is spaced out ("bridge reply").
 */
export function toolLabel(name: string): string {
  if (name in NAMED) {
    return NAMED[name]!.label
  }

  const found = verbOf(name)

  if (!found) {
    return name.split(/[_.]/).filter(Boolean).join(' ') || name
  }

  const verb = t(`agent.tools.verbs.${found.verb}`)

  if (!found.rest.length) {
    return verb
  }

  const many = found.verb === 'list' || found.verb === 'search'
  const words = found.rest.map((part, at) => noun(part, many && at === found.rest.length - 1 ? 'many' : 'of'))

  return t('agent.tools.label', { verb, noun: words.join(' ') })
}

/**
 * The icon of a tool by what it does.
 */
export function toolIcon(name: string): IconName {
  if (name in NAMED) {
    return NAMED[name]!.icon
  }

  const found = verbOf(name)

  return found ? ICONS[found.verb] : 'cpu'
}

function shortened(text: string, limit: number): string {
  return text.length > limit ? `${text.slice(0, limit - 1)}…` : text
}

/**
 * A short target from a call's arguments: its URL, else the first `<kind>_id`
 * ("request #812"), else a query or name, shortened.
 */
export function toolTarget(args: Record<string, unknown> | null, limit = 160): string {
  if (!args) {
    return ''
  }

  if (typeof args.agent === 'string' && args.agent) {
    return args.agent
  }

  if (typeof args.url === 'string' && args.url.trim()) {
    return shortened(args.url.trim(), limit)
  }

  for (const [key, value] of Object.entries(args)) {
    const match = /^(.+)_id$/.exec(key)

    if (match && (typeof value === 'number' || typeof value === 'string')) {
      return `${isNoun(match[1]!) ? noun(match[1]!, 'target') : match[1]!.replace(/_/g, ' ')} #${value}`
    }
  }

  for (const key of TARGET_KEYS) {
    const value = args[key]

    if (typeof value === 'string' && value.trim()) {
      return shortened(value.trim(), limit)
    }
  }

  return ''
}

