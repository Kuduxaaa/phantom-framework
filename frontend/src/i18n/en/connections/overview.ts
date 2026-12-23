/**
 * English: the unified connection rows (kind, status, client, access),
 * their row menu, and the set-up and attention steps of the AI & Agents
 * overview.
 */

const overview = {
  kinds: {
    standard: 'Standard AI',
    bridge:   'Bridge',
  },

  rows: {
    noModel:       'No default model',
    noClient:      'No client yet',
    custom:        'Custom',
    withoutAsking: '{count} without asking',
    limitedVaults: 'limited workspaces',
  },

  status: {
    disabled:     'Disabled',
    revoked:      'Revoked',
    expired:      'Expired',
    connected:    'Connected',
    degraded:     'Degraded',
    disconnected: 'Disconnected',
    waiting:      'Waiting for the first connection',
  },

  menu: {
    test:            'Test connection',
    editPermissions: 'Edit permissions',
    rotate:          'Rotate token and show setup',
    disconnect:      'Disconnect now',
    revoke:          'Revoke…',
  },

  steps: {
    mcpOn:            'MCP server is on',
    mcpOff:           'Turn the MCP server on',
    mcpOnText:        'Agents with a token can reach Phantom. Turn it off to cut every agent at once.',
    mcpOffText:       'While it is off every external agent is refused and its open streams are closed.',
    turnOff:          'Turn off',
    turnOn:           'Turn on',
    providersReady:   '{count} model provider ready | {count} model providers ready',
    providersText:    'Chat with them from the Agent page. Add OpenAI, Anthropic, DeepSeek, Gemini, Ollama or any compatible endpoint.',
    addAnother:       'Add another',
    enableProvider:   'Enable a model provider',
    enableText:       '{count} provider is set up but disabled. Enable one to chat from the Agent page. | {count} providers are set up but disabled. Enable one to chat from the Agent page.',
    showConnections:  'Show connections',
    addModelTitle:    'Add a model to chat with',
    addModelText:     'Standard AI: Phantom calls OpenAI, Anthropic, DeepSeek, Gemini, Ollama, LM Studio or any compatible endpoint.',
    addModel:         'Add model',
    agentsOnline:     '{count} external agent connected | {count} external agents connected',
    agentsText:       'Claude Code, Codex or any MCP client works with Phantom through its token and grants.',
    connectTitle:     'Connect an external agent',
    waitingOne:       'No agent is connected right now. Start the client that holds your token, or connect a new one.',
    waitingMany:      'No agent is connected right now. Start the client that holds one of your {count} tokens, or connect a new one.',
    bridgeText:       'Bridge: Claude Code, Codex or any MCP client connects with a token and works with Phantom.',
    connect:          'Connect',
    approvals:        '{count} call waits for your approval | {count} calls wait for your approval',
    approvalsText:    'An agent asked to do something beyond reading. Approve or deny it in the conversation.',
    review:           'Review',
    testFailed:       '{name} failed its last test',
    testFailedText:   'Check the key and the address, then test again.',
    testAgain:        'Test again',
    notConnected:     '{name} has not connected yet',
    notConnectedText: 'Run the commands shown when it was created. Lost them? Rotate the token from its row to get new ones.',
  },
}

export default overview
