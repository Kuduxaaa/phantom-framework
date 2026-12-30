/**
 * The command palette's catalogue and search: navigation, creation
 * actions, the agent's commands, proxy control, workspace switching and jumps to targets,
 * findings, notes, captured requests, signatures and tags of the active
 * workspace, filtered by the query and grouped in display order. Groups are ids; `groupLabel`
 * names them in the interface language.
 */

import { watchDebounced } from '@vueuse/core'
import { computed, ref, type Ref } from 'vue'
import { useRouter } from 'vue-router'
import type { NoteSummary } from '@/api/notesTypes'
import { notesApi, signaturesApi } from '@/api/resources'
import type { Signature } from '@/api/types'
import type { IconName } from '@/components/icons/icon-paths'
import { type MessageKey, t } from '@/i18n'
import { useAgentCommands } from '@/composables/useAgentCommands'
import { useDetailLayout } from '@/composables/useDetailLayout'
import { useAnnotationsStore } from '@/stores/annotations'
import { useDecoderStore } from '@/stores/decoder'
import { useFindingsStore } from '@/stores/findings'
import { useProxyStore } from '@/stores/proxy'
import { useSafetyStore } from '@/stores/safety'
import { useTargetsStore } from '@/stores/targets'
import { useTemplatesStore } from '@/stores/templates'
import { useUiStore } from '@/stores/ui'
import { useWorkspaceStore } from '@/stores/workspace'
import { enumLabel } from '@/utils/menus/finding'
import { programsConnected } from '@/composables/useModules'
import { SCOPE_PATH } from '@/utils/navItems'
import { tagPath } from '@/utils/tagPage'

export interface Command {
  id: string
  group: 'Navigate' | 'Actions' | 'Jump to'
  label: string
  icon: IconName
  kbd?: string
  sub?: string
  found?: boolean
  run: () => void | Promise<void>
}

const GROUP_KEYS: Record<Command['group'], MessageKey> = {
  'Navigate': 'palette.groups.navigate',
  'Actions':  'palette.groups.actions',
  'Jump to':  'palette.groups.jump',
}

/**
 * The shown name of a command group.
 */
export function groupLabel(group: string): string {
  const key = GROUP_KEYS[group as Command['group']]

  return key ? t(key) : group
}

export function usePaletteCommands(query: Ref<string>) {
  const ui = useUiStore()
  const router = useRouter()
  const decoder = useDecoderStore()
  const workspace = useWorkspaceStore()
  const targets = useTargetsStore()
  const findings = useFindingsStore()
  const templates = useTemplatesStore()
  const proxy = useProxyStore()
  const safety = useSafetyStore()
  const annotations = useAnnotationsStore()
  const agentCommands = useAgentCommands()
  const historyLayout = useDetailLayout('history')
  const notes = ref<NoteSummary[]>([])
  const signatures = ref<Signature[]>([])

  /**
   * Notes (titles and text) and signatures are searched by the backend
   * shortly after typing stops.
   */
  watchDebounced(query, async (value) => {
    const search = value.trim()

    if (search.length < 2 || !workspace.ready) {
      notes.value = []
      signatures.value = []

      return
    }

    const [page, library] = await Promise.all([
      notesApi.list({ search, limit: 8 }).catch(() => null),
      signaturesApi.page({ search, limit: 8 }).catch(() => null),
    ])

    if (query.value.trim() === search) {
      notes.value = page?.items ?? []
      signatures.value = library?.items ?? []
    }
  }, { debounce: 180 })

  function openDecoder(): void {
    decoder.focus()
    void router.push({ path: '/proxy', query: { tool: 'decoder' } })
  }

  function nav(path: string): () => void {
    return () => {
      void router.push(path)
    }
  }

  const commands = computed<Command[]>(() => {
    const hasWorkspace = workspace.ready

    const list: Command[] = [
      { id: 'go-overview', group: 'Navigate', label: t('palette.go.overview'), kbd: 'G V', icon: 'grid', run: nav('/overview') },
      { id: 'go-scope', group: 'Navigate', label: t('palette.go.scope'), sub: t('palette.go.scopeSub'), icon: 'target', run: nav(SCOPE_PATH) },
      { id: 'go-rules', group: 'Navigate', label: t('palette.go.rules'), sub: t('palette.go.rulesSub'), icon: 'settings', run: nav('/overview?tab=rules') },
      { id: 'go-targets', group: 'Navigate', label: t('palette.go.targets'), kbd: 'G T', icon: 'target', run: nav('/targets') },
      { id: 'go-recon', group: 'Navigate', label: t('palette.go.recon'), kbd: 'G C', icon: 'crosshair', run: nav('/recon') },
      ...(programsConnected.value ? [{ id: 'go-programs', group: 'Navigate', label: t('palette.go.programs'), kbd: 'G O', icon: 'briefcase', run: nav('/programs') } as Command] : []),
      { id: 'go-browser', group: 'Navigate', label: t('palette.go.browser'), kbd: 'G B', icon: 'browser', run: nav('/browser') },
      { id: 'go-scans', group: 'Navigate', label: t('palette.go.scans'), kbd: 'G S', icon: 'scan', run: nav('/scans') },
      { id: 'go-autopilot', group: 'Navigate', label: t('palette.go.autopilot'), kbd: 'G U', icon: 'cpu', run: nav('/autopilot') },
      { id: 'go-plans', group: 'Navigate', label: t('palette.go.plans'), kbd: 'G M', icon: 'layers', run: nav('/plans') },
      { id: 'go-sigs', group: 'Navigate', label: t('palette.go.signatures'), kbd: 'G I', icon: 'signature', run: nav('/signatures') },
      { id: 'go-skills', group: 'Navigate', label: t('palette.go.skills'), kbd: 'G K', icon: 'skill', run: nav('/skills') },
      { id: 'go-files', group: 'Navigate', label: t('palette.go.files'), kbd: 'G E', icon: 'folder', run: nav('/files') },
      { id: 'go-decoder', group: 'Navigate', label: t('palette.go.decoder'), sub: t('palette.go.decoderSub'), icon: 'decoder', run: openDecoder },
      { id: 'go-payloads', group: 'Navigate', label: t('palette.go.payloads'), kbd: 'G L', icon: 'payload', run: nav('/payloads') },
      { id: 'go-notes', group: 'Navigate', label: t('palette.go.notes'), kbd: 'G N', icon: 'note', run: nav('/notes') },
      { id: 'go-reports', group: 'Navigate', label: t('palette.go.reports'), kbd: 'G R', icon: 'report', run: nav('/reports') },
      { id: 'go-settings', group: 'Navigate', label: t('palette.go.settings'), kbd: 'G ,', icon: 'settings', run: nav('/settings') },
      { id: 'go-proxy', group: 'Navigate', label: t('palette.go.proxy'), kbd: 'G P', icon: 'proxy', run: nav('/proxy') },
      ...agentCommands.value,
      { id: 'new-sig', group: 'Actions', label: t('palette.actions.newSignature'), icon: 'plus', run: () => ui.open('signature') },
      { id: 'shortcuts', group: 'Actions', label: t('shell.shortcuts.title'), kbd: '?', icon: 'command', run: () => ui.open('shortcuts') },
      safety.halted
        ? { id: 'resume-all', group: 'Actions', label: t('shell.halt.resume'), sub: t('shell.halt.title'), icon: 'play', run: () => safety.resume().then(() => ui.notify(t('shell.halt.resumed'))).catch(ui.fail) }
        : { id: 'stop-all', group: 'Actions', label: t('shell.halt.stop'), sub: t('shell.halt.stopSub'), icon: 'stop', run: () => safety.stop().then(() => ui.notify(t('shell.halt.stopped'))).catch(ui.fail) },
    ]

    if (hasWorkspace) {
      list.push(
        { id: 'new-target', group: 'Actions', label: t('palette.actions.newTarget'), icon: 'plus', run: () => ui.open('target') },
        { id: 'new-scan', group: 'Actions', label: t('palette.actions.newScan'), icon: 'play', run: () => ui.open('scan') },
        { id: 'new-finding', group: 'Actions', label: t('palette.actions.newFinding'), icon: 'bug', run: () => ui.open('finding') },
        {
          id: 'proxy-toggle',
          group: 'Actions',
          label: proxy.capturingHere ? t('palette.actions.stopCapture') : t('palette.actions.startCapture'),
          icon: proxy.capturingHere ? 'pause' : 'play',
          run: async () => {
            try {
              await proxy.togglePause()
            } catch (error) {
              ui.fail(error)
            }
          },
        },
        {
          id:    'history-layout',
          group: 'Actions',
          label: historyLayout.chosen.value === 'bottom' ? t('palette.actions.detailBeside') : t('palette.actions.detailBelow'),
          sub:   t('palette.actions.historyLayout'),
          kbd:   'Alt L',
          icon:  historyLayout.chosen.value === 'bottom' ? 'inspector' : 'panel-bottom',
          run:   historyLayout.toggle,
        },
      )
    }

    if (query.value.trim()) {
      for (const target of targets.items) {
        list.push({
          id: `target-${target.id}`,
          group: 'Jump to',
          label: target.identifier,
          sub: t('palette.jump.target', { count: target.findings_count }),
          icon: 'target',
          run: () => {
            void router.push(`/targets/${target.id}`)
          },
        })
      }

      for (const finding of findings.items) {
        list.push({
          id: `finding-${finding.id}`,
          group: 'Jump to',
          label: finding.title,
          sub: t('palette.jump.finding', { severity: enumLabel(finding.severity).toLowerCase() }),
          icon: 'bug',
          run: () => {
            void router.push({ path: '/targets', query: { finding: String(finding.id) } })
          },
        })
      }

      for (const note of notes.value) {
        list.push({
          id:    `note-${note.id}`,
          group: 'Jump to',
          label: note.title || t('palette.jump.untitled'),
          sub:   t('palette.jump.note'),
          icon:  'note',
          found: true,
          run:   () => void router.push({ path: '/notes', query: { note: String(note.id) } }),
        })
      }

      if (hasWorkspace) {
        const search = query.value.trim()

        list.push({
          id:    'search-history',
          group: 'Jump to',
          label: t('palette.jump.requests', { query: search }),
          sub:   t('palette.jump.requestsSub'),
          icon:  'proxy',
          found: true,
          run:   () => void router.push({ path: '/proxy', query: { tool: 'history', search } }),
        })
      }

      for (const tag of annotations.tags) {
        list.push({
          id:    `tag-${tag.id}`,
          group: 'Jump to',
          label: t('palette.jump.tag', { name: tag.name }),
          sub:   t('palette.jump.tagSub', { count: tag.count }),
          icon:  'tag',
          run:   nav(tagPath(tag.id)),
        })
      }

      for (const template of signatures.value) {
        list.push({
          id: `sig-${template.id}`,
          group: 'Jump to',
          label: template.signature_id,
          sub: t('palette.jump.signature', { version: template.version }),
          icon: 'signature',
          found: true,
          run: () => {
            void templates.setActive(String(template.id)).catch(ui.fail)
            void router.push('/signatures')
          },
        })
      }
    }

    return list
  })

  const matches = computed<Command[]>(() => {
    const q = query.value.toLowerCase().trim()

    if (!q) {
      return commands.value
    }

    return commands.value.filter((c) => c.found || `${c.label} ${groupLabel(c.group)} ${c.sub ?? ''}`.toLowerCase().includes(q)).slice(0, 60)
  })

  const grouped = computed<Record<string, Command[]>>(() => {
    const acc: Record<string, Command[]> = {}

    for (const c of matches.value) {
      ;(acc[c.group] ??= []).push(c)
    }

    return acc
  })

  const ordered = computed<Command[]>(() => Object.values(grouped.value).flat())

  return { matches, grouped, ordered }
}
