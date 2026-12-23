/**
 * English: the first-run onboarding (`/welcome`): the step rail, each
 * step's heading and lead, the footer actions and the summary.
 */

const welcome = {
  tagline:  'Your research workstation, on this machine.',
  progress: 'Setup steps',
  stepOf:   'Step {current} of {total}',
  done:     'Done',
  current:  'Current step',

  steps: {
    language: 'Language',
    theme:    'Theme',
    vault:    'Target',
    agent:    'Connect an agent',
    done:     'Ready',
  },

  mode: {
    preview: 'Preview. Setup is not marked as finished; a workspace or token is created only when you confirm it.',
    again:   'Running setup again. Your workspaces, notes and connections stay as they are.',
  },

  language: {
    title: 'Choose your language',
    lead:  'Menus, labels and messages follow it at once. Requests, payloads, code and your own notes are never translated.',
  },

  theme: {
    title: 'Pick a theme',
    lead:  'Kuro is the black ground Phantom is drawn on; Shiro is warm paper for bright rooms. System follows your operating system.',
  },

  vault: {
    title:        'What will you test?',
    lead:         'A domain you have permission to test. It becomes the first thing in scope; add or change it any time in Overview.',
    leadOptional: 'You already have research here, so this step is optional. Skip it, or add a separate place for another domain.',
    scopeShow:    'Add scope rules now',
    scopeHide:    'Leave scope rules for later',
    scopeHint:    'Without rules, the domain and its subdomains are in scope.',
    created:      '{name} is ready',
    createdText:  'It is in scope. Change the rules any time in Overview.',
  },

  agent: {
    title:      'Connect an agent',
    lead:       'Let Claude Code, Codex or another MCP client work beside you with a token you control. It reaches Phantom only through MCP and the Bridge, with the permissions you pick.',
    later:      'Optional. Skip it and set it up any time in Settings → AI & Agents.',
    loading:    'Loading permissions…',
    loadFailed: 'Cannot load the permission model: {error}',
    issued:     'The token is shown only here. Copy it and finish the client steps, then continue.',
  },

  summary: {
    title:         'Phantom is ready',
    lead:          'Here is what you set up. All of it can be changed later in Settings.',
    language:      'Language',
    theme:         'Theme',
    vault:         'Target',
    agent:         'Agent',
    vaultNone:     'None yet',
    vaultExisting: 'Your research is still here | Your research is still here',
    agentLater:    'Later, in Settings → AI & Agents',
    agentToken:    '{name} · {client}',
    previewNote:   'Preview: Open Phantom does not mark setup as finished.',
    failed:        'Cannot finish setup: {error}',
  },

  actions: {
    createVault: 'Continue',
    skipVault:   'Skip',
    later:       'Later',
    createToken: 'Create token',
    open:        'Open Phantom',
    opening:     'Opening…',
    creating:    'Creating…',
  },

  keys: {
    enter: '{key} to continue',
    back:  '{key} to go back',
  },
}

export type WelcomeMessages = typeof welcome

export default welcome
