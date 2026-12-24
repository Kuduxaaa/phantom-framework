/**
 * English: the first-run onboarding (`/welcome`): each step's heading
 * and lead, and the footer actions.
 */

const welcome = {
  progress: 'Setup steps',

  steps: {
    look:  'Look',
    vault: 'Target',
    agent: 'Agent',
  },

  mode: {
    preview: 'Preview. Setup is not marked as finished; a workspace or token is created only when you confirm it.',
    again:   'Running setup again. Your workspaces, notes and connections stay as they are.',
  },

  look: {
    title: 'Make it yours',
    lead:  'Applies at once, and you can change it any time in Settings.',
  },

  vault: {
    title:        'What will you test?',
    lead:         'A domain you have permission to test. It becomes your first target. You can scan anything else later, too.',
    leadOptional: 'You already have research here, so this step is optional. Skip it, or add a separate place for another domain.',
    scopeShow:    'Add scope rules now',
    scopeHide:    'Leave scope rules for later',
    scopeHint:    'Only needed when a client or a program gives you limits. Without rules nothing is blocked.',
    sample:       'Nothing to test yet?',
    sampleAction: 'Look around with sample data',
    created:      '{name} is ready',
    createdText:  'It is your first target. Scope rules are in Overview, if you ever need them.',
  },

  agent: {
    title:         'Who should do the work?',
    lead:          'Phantom is built around an agent. Connect a model and just tell it what you need. The key is stored on this machine and only sent to the provider.',
    connectTitle:  'Connect {name}',
    connectLead:   'The rest has good defaults. Limits and prices are in Settings.',
    externalTitle: 'Bring your own agent',
    externalLead:  'Claude Code, Codex or another MCP client works here with a token you control and the permissions you pick.',
    other:         'Already work in Claude Code or Codex?',
    otherAction:   'Connect it instead',
    connected:     '{name} is connected. You can add more in Settings.',
    loadFailed:    'Cannot load the permission model: {error}',
    issued:        'The token is shown only here. Copy it and finish the client steps, then open Phantom.',
  },

  failed: 'Cannot finish setup: {error}',

  actions: {
    createVault: 'Continue',
    skipVault:   'Skip',
    later:       'Skip for now',
    connect:     'Connect',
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
