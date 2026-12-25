/**
 * English: the AI & Agents head, what needs the user, the two
 * kinds of connection, the rules no grant overrides and
 * the Activity tab.
 */

const overview = {
  module: {
    title:         'AI & Agents',
    lead:          'The models and agents that work here, and what each may do.',
    add:           'Add connection',
    loadFailed:    'Could not load AI connections: {error}',
    retry:         'Retry',
    loading:       'Loading',
  },

  attention: {
    devTitle:      'Development mode: MCP needs no token',
    devText:       'The backend runs with {env}, so every MCP request acts with every grant. Unset it and restart the backend to require tokens.',
    needsYou:      'Needs you',
    testOk:        'Connected, {count} model | Connected, {count} models',
    testFailed:    'Test failed',
  },

  kinds: {
    heading:       'Two ways to bring AI into Phantom',
    choose:        'What do you want to connect?',
    empty:         'Nothing connected yet',
    standard: {
      title:       'Standard AI',
      line:        'You chat with it on the Agent page. It works with Phantom\'s tools under the permissions you set.',
      examples:    'OpenAI, Anthropic, DeepSeek, Gemini, Ollama, LM Studio or any compatible server',
      action:      'Add a model',
    },
    bridge: {
      title:       'Bridge',
      line:        'An agent you already run uses Phantom\'s tools from its own session, with a token.',
      examples:    'Claude Code with a live channel, Codex or any MCP client',
      action:      'Connect an agent',
    },
  },

  rules: {
    title:         'Never allowed, whatever the grants',
    text:          'So an agent can never widen its own access or reach outside this workstation. Everything else follows the grants: Full access includes changing the scope, deleting targets and history, unmasked secrets, and finalising and exporting reports.',
  },

  activity: {
    label:         'Activity',
    calls:         'Agent calls',
    usage:         'Model usage',
    usageEmpty:    'Usage appears once a model provider has answered on the Agent page.',
  },
}

export default overview
