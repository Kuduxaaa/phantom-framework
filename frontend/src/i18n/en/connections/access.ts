/**
 * English: the MCP switch, the issued token and client setups, token
 * expiry, the activity trail, what agents receive of captured data, and
 * the toasts of the connections stores. Spread into `connections` at its
 * top level.
 */

const access = {
  copy: {
    copied:      'Copied {what}',
    failed:      'Copy failed; select the text and copy it by hand',
    whatToken:   'the token',
    whatCommand: 'the command',
    whatConfig:  'the {label} configuration',
  },

  mcp: {
    titleOn:    'MCP server on',
    titleOff:   'MCP server off',
    textOn:     'Agents with a token can reach Phantom over MCP and the Agent Bridge.',
    textOff:    'Every agent request answers {code} and open agent streams are closed. The interface keeps working; agents cannot turn it back on.',
    label:      'MCP server',
    loadFailed: 'Could not read the MCP switch: {error}',
    turnedOn:   'MCP is on: agents can connect',
    turnedOff:  'MCP is off: agent connections are closed',
  },

  token: {
    onceNew:        'Token for {name}. Copy it now: it is shown only once.',
    onceRotated:    'New secret for {name}. Copy it now: it is shown only once.',
    rotatedText:    'The previous secret is already revoked; update every client that used it.',
    keptText:       'Phantom keeps only a keyed hash. If you lose it, rotate the token.',
    aria:           'Token',
    copyToken:      'Copy token',
    bridgeTitle:    'Connect your Bridge client',
    bridgeHint:     'Send the token as {header} to {endpoint} and start with {hello}. The protocol is in docs/agent-protocol.md; the reference client runs as is:',
    reference:      'Reference client',
    referenceText:  'From a Phantom checkout, with httpx installed.',
    referenceAria:  'Copy the reference client command',
    addCodex:       'Add it to Codex',
    addMcp:         'Add it to your MCP client',
    otherClients:   'Other MCP clients',
    urlHint:        'Uses the address this interface reaches the API on. The backend also serves {path} directly on its own port.',
    mcpUrl:         'MCP URL',
    copyConfigAria: 'Copy {label} configuration',
  },

  snippets: {
    codex:     'Codex (config.toml)',
    codexHint: 'Add to ~/.codex/config.toml.',
    json:      'Generic MCP client (JSON)',
    jsonHint:  'For clients configured with an mcpServers object.',
    stdio:     'stdio bridge (JSON)',
    stdioHint: 'For clients that can only launch a command. The client starts it; nothing to run by hand.',
  },

  expiry: {
    days:   '{count} day | {count} days',
    custom: 'Custom',
    never:  'Never',

    neverExpires: 'Never expires',
    expired:      'Expired {when}',
    expires:      'Expires {when}',
  },

  activity: {
    integrity: {
      label:    'Audit trail integrity',
      ok:       'Verified: {sealed} sealed rows match their seals',
      waiting:  '{count} newer rows are sealed within a minute',
      broken:   'Does not verify: {reason} (rows {from} to {to})',
      head:     'Head hash',
      headHint: 'Keep this value outside Phantom; a later export whose chain does not lead here was rewritten.',
      verify:   'Verify now',
      export:   'Export trail',
      copied:   'Head hash copied',
    },
    filterLabel:   'Filter activity',
    agent:         'Agent',
    vault:         'Workspace',
    outcome:       'Outcome',
    allAgents:     'All agents',
    allVaults:     'All workspaces',
    anyOutcome:    'Any outcome',
    allowed:       'Allowed',
    denied:        'Denied',
    failed:        'Failed',
    refresh:       'Refresh',
    retry:         'Retry',
    trail:         'Audit trail',
    loading:       'Loading',
    loadFailed:    'Could not load the activity',
    you:           'You',
    devMode:       'Development mode',
    unknown:       'Unknown agent',
    error:         'Error: {code}',
    vaultId:       'Workspace {id}',
    emptyFiltered: 'Nothing recorded for these filters',
    emptyYet:      'Nothing recorded yet',
    emptyText:     'Agent calls appear here as soon as a client uses a token.',
    meta:          'Every agent tool call, resource read, connection and refusal, and your token changes. Kept for 90 days, at most 20,000 rows.',
    loadOlder:     'Load older',

    outcomes: {
      ok:     'allowed',
      denied: 'denied',
      error:  'error',
    },
  },

  agentsPolicy: {
    title:       'AI agents (MCP)',
    text:        'Agents connected over MCP read history, intercepted messages, findings and scan logs. Only you can change what they see; an agent cannot widen its own access.',
    receive:     'What agents receive',
    maskTitle:   'Mask secrets',
    maskText:    'Credentials, cookies and tokens reach agents as typed placeholders. Agents can still replay with them; the originals are restored on send.',
    shareTitle:  'Share as captured',
    shareText:   'Agents receive captured values unchanged, including live credentials.',
    nowMasked:   'Agents now receive masked secrets',
    nowCaptured: 'Agents now receive captured secrets',
    revealTitle: 'Let agents ask to reveal for one call',
    revealText:  'Tools that return captured data accept {code}. Off by default.',
    revealOn:    'Agents may ask to reveal secrets per call',
    revealOff:   'Agents can no longer ask to reveal secrets',
  },

  store: {
    loadFailed:   'Could not load connections',
    saved:        'Saved {name}',
    revoked:      'Revoked {name}; its next request is refused',
    disconnected: 'Disconnected {name}',
  },
}

export default access
