/**
 * English: the AI & Agents head, its Overview tab (state tiles, next
 * steps, the two kinds of connection), the rules no grant overrides and
 * the Activity tab.
 */

const overview = {
  module: {
    title:         'AI & Agents',
    lead:          'Models Phantom talks to and agents that connect to Phantom, what they may do, and what they did. Applies to every workspace.',
    add:           'Add connection',
    loadFailed:    'Could not load AI connections: {error}',
    retry:         'Retry',
    loading:       'Loading',
  },

  overview: {
    devTitle:      'Development mode: MCP needs no token',
    devText:       'The backend runs with {env}, so every MCP request acts with every grant on every workspace. Unset it and restart the backend to require tokens.',
    needsYou:      'Needs you',
    nextSteps:     'Next steps',
    setUp:         '{done} of {total} set up',
    foot:          'Agents can never change tokens, grants, providers, the MCP server or your privacy policies, whatever they are granted.',
    seeRules:      'See the rules',
    testOk:        'Connected, {count} model | Connected, {count} models',
    testFailed:    'Test failed',
  },

  stats: {
    label:         'State at a glance',
    mcp:           'MCP server',
    mcpOn:         'Agents can connect',
    mcpOff:        'Every agent refused',
    agents:        'External agents',
    agentsSub:     'online · {known} known',
    providers:     'Model providers',
    providersOk:   '{healthy} passed the last test',
    providersNone: 'none enabled',
    approvals:     'Approvals',
    waiting:       'waiting for you',
    nothing:       'nothing waiting',
    calls:         'Agent calls',
    callsSub:      'last 24 hours',
  },

  kinds: {
    heading:       'Two ways to bring AI into Phantom',
    choose:        'What do you want to connect?',
    empty:         'Nothing connected yet',
    standard: {
      title:       'Standard AI',
      line:        'Phantom talks to a model. You chat on the Agent page; the model works with Phantom\'s tools under the permissions you set.',
      action:      'Add a model',
    },
    bridge: {
      title:       'Bridge',
      line:        'An agent you already run connects to Phantom with a token and uses its tools from its own session.',
      examples:    'Claude Code (live channel) · Codex · any MCP client',
      action:      'Connect an agent',
    },
  },

  steps: {
    done:          ' (done)',
    needsYou:      ' (needs you)',
    todo:          ' (to do)',
  },

  rules: {
    title:         'Never allowed, whatever the grants',
    text:          'So an agent can never widen its own access or reach outside this workstation. Everything else follows the grants: Full access includes changing a workspace\'s scope, creating and deleting workspaces, deleting history, unmasked secrets, and finalising and exporting reports.',
  },

  activity: {
    label:         'Activity',
    calls:         'Agent calls',
    usage:         'Model usage',
    usageEmpty:    'Usage appears once a model provider has answered on the Agent page.',
  },
}

export default overview
