/**
 * English: describing a workflow in words on the Workflows page.
 */

const workflows = {
  describe: {
    label:       'Describe a job',
    placeholder: 'Tell me every day which findings are still new…',
    send:        'Ask the agent to build it',
    hint:        'The agent builds it. It stays off until you turn it on.',
    noAgent:     'Connect an agent first, in Settings → Connections.',
    readOnly:    '{name} may only read here. Let it create workspace items in Settings → Connections.',
    made:        'Built and turned off. Look it over, then turn it on',
  },
}

export type WorkflowsMessages = typeof workflows

export default workflows
