/**
 * English: the AI composer sheet (titles per step, footer), the Bridge
 * client choice and form, and the errors and checks of the provider and
 * token flows.
 */

const composer = {
  sheet: {
    add:              'Add connection',
    addLead:          'Pick the kind of AI to bring into Phantom.',
    issuedRotated:    'New token for {name}',
    issuedReady:      '{name} is ready',
    issuedLead:       'Copy the token now: it is shown only once. Then follow the steps.',
    editName:         'Edit {name}',
    editProvider:     'Standard AI · changes apply to the next call.',
    editToken:        'Bridge · changes apply to its next request and close its open streams.',
    addPreset:        'Add {name}',
    addStandard:      'Add Standard AI',
    presetLead:       'Phantom calls this model itself. Nothing is sent until you start a conversation and confirm what it shares.',
    standardLead:     'Pick the model provider. Cloud providers need an API key; local ones run on this machine or your network.',
    connectClient:    'Connect {name}',
    addBridge:        'Add a Bridge connection',
    clientLead:       'Name it, choose what it may do, then copy the token and run the steps shown.',
    bridgeLead:       'An agent you run elsewhere connects to Phantom with its own token.',
    added:            'Added {name}; pick it on the Agent page',
    saved:            'Saved {name}',
  },

  footer: {
    copied:           'Done, I copied it',
    saveChanges:      'Save changes',
    addProvider:      'Add provider',
    createToken:      'Create token',
  },

  clients: {
    title:            'Which agent connects?',
    hint:             'Every Bridge connection gets its own token, works across all workspaces and does only what its permissions allow.',
    claudeCode: {
      line:           'Live channel: what you write on the Agent page arrives in your running Claude Code session, and it answers there with every Phantom tool.',
      placeholder:    'Claude Code on my laptop',
    },
    codex: {
      line:           'Codex calls Phantom’s tools over MCP with a token, configured in its config.toml.',
      placeholder:    'Codex on my laptop',
    },
    mcp: {
      title:          'Another MCP client',
      line:           'Cursor, Claude Desktop or any client that speaks MCP over HTTP or stdio calls Phantom’s tools with a token.',
      name:           'MCP client',
      placeholder:    'My MCP client',
    },
    custom: {
      title:          'Custom Bridge client',
      line:           'Your own agent talks to the Agent Bridge API (conversations, tasks, approvals) with a token. See the Bridge protocol in the documentation.',
      name:           'Bridge client',
      placeholder:    'My research agent',
    },
  },

  bridgeForm: {
    name:             'Name',
    nameHint:         'Shown in the Agent picker and the activity.',
    placeholder:      'My agent',
    note:             'Note',
    noteHint:         'Optional; where and why it is used.',
    notePlaceholder:  'Recon assistant',
    limited:          'This token is limited to {count} workspace, set before AI access became global. | This token is limited to {count} workspaces, set before AI access became global.',
    allowAll:         'Allow every workspace',
    permissions:      'Permissions',
    permissionsHint:  'Checked by Phantom before every tool call. Full access is everything a grant can allow; the rules on the Access tab stay refused whatever you pick.',
    expiry:           'Expiry',
    expiryNow:        '{text}.',
    changeExpiry:     'Change expiry',
    expiresAfter:     'Expires after',
    expiryDate:       'Expiry date',
  },

  flow: {
    tokenFailed:      'Could not save the connection',
    providerFailed:   'Could not save the provider',
    chooseProvider:   'Choose a provider',
    nameRequired:     'Name the connection so you recognise it later',
    futureExpiry:     'Choose a future expiry date',
    modelsFound:      '{count} model found ({ms} ms) | {count} models found ({ms} ms)',
    modelsFailed:     'Could not list the models',
  },
}

export default composer
