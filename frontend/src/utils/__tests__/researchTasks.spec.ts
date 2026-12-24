// @vitest-environment happy-dom

import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

vi.mock('vue-router', () => ({ useRoute: () => ({ path: '/agent' }), useRouter: () => ({ push: vi.fn() }) }))

const { draftReportDraft, explainDraft, findingReportDraft, fixDraft, inspectDraft, otherUserDraft, summariseDraft, triageDraft, verifyDraft, workflowDraft } = await import('@/utils/agent/researchTasks')
const { useAttachToAgent } = await import('@/composables/useAttachToAgent')
const { useAgentComposerStore } = await import('@/stores/agentComposer')

describe('research tasks', () => {
  beforeEach(() => {
    sessionStorage.clear()
    setActivePinia(createPinia())
  })

  it('attach the object and the method, and ask for evidence-linked output', () => {
    const drafts = [
      triageDraft({ id: 7, title: 'Open redirect' }),
      explainDraft({ id: 12, label: 'GET app.test/login' }),
      draftReportDraft({ id: 3, title: 'Q4 pentest' }),
      summariseDraft({ id: 1, name: 'Acme' }),
      verifyDraft({ id: 7, title: 'Open redirect' }),
      findingReportDraft({ id: 7, title: 'Open redirect' }),
      fixDraft({ id: 7, title: 'Open redirect' }),
      inspectDraft({ id: 12, label: 'GET app.test/login' }),
      otherUserDraft({ id: 12, label: 'GET app.test/login' }),
    ]

    expect(drafts.map((draft) => draft.refs[0]?.kind)).toEqual(['finding', 'flow', 'report', 'workspace', 'finding', 'finding', 'finding', 'flow', 'flow'])
    expect(triageDraft({ id: 7, title: 'x' }).refs.filter((ref) => ref.kind === 'skill').map((ref) => ref.id)).toEqual(['finding-validation', 'severity-assessment'])
    expect(drafts.every((draft) => draft.text.includes('[[kind:id]]') && draft.text.includes('did not verify'))).toBe(true)
    expect(triageDraft({ id: 7, title: 'x' }).text).toContain('[[finding:7]]')
  })

  it('hand a workflow over in the user\'s own words', () => {
    const draft = workflowDraft('  Tell me about new findings  ')

    expect(draft.refs).toEqual([])
    expect(draft.text.startsWith('Tell me about new findings\n\nBuild a workflow')).toBe(true)
  })

  it('go into the composer after what was written, without sending', () => {
    const composer = useAgentComposerStore()
    const agent = useAttachToAgent()

    composer.setText('Context first.')
    agent.start(triageDraft({ id: 7, title: 'Open redirect' }))

    expect(composer.draft.text.startsWith('Context first.\n\nTriage [[finding:7]]')).toBe(true)
    expect(composer.draft.refs.map((ref) => `${ref.kind}:${ref.id}`)).toEqual(['finding:7', 'skill:finding-validation', 'skill:severity-assessment'])
  })
})
