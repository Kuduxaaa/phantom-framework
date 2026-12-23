/**
 * English: model providers (Standard AI): the preset list, the
 * connection, credential and model forms, test results, form problems,
 * token and cost formatting, and the usage card.
 */

const providers = {
  loadFailed: 'Could not load providers',

  modes: {
    remote: 'remote',
    local:  'local',
  },

  presets: {
    cloud:        'Cloud',
    local:        'On this machine or network',
    yourEndpoint: 'your endpoint',

    hints: {
      openai:            'API key from platform.openai.com',
      anthropic:         'API key from console.anthropic.com',
      deepseek:          'API key from platform.deepseek.com',
      gemini:            'API key from Google AI Studio',
      openai_compatible: 'Any endpoint that speaks /chat/completions',
      ollama:            'Ollama on this machine (its OpenAI endpoint)',
      lmstudio:          'LM Studio local server',
    },
  },

  form: {
    connection:      'Connection',
    connectionHint:  '{hint}. Remote providers are reached over https and only on public addresses.',
    name:            'Name',
    namePlaceholder: 'Display name',
    whereItRuns:     'Where it runs',
    remote:          'Remote',
    local:           'Local',
    baseUrl:         'Base URL',
    baseUrlLocal:    'http is allowed for a local provider.',
    baseUrlRemote:   'https only.',
    confirmText:     'Phantom will connect to exactly {target} for this provider, and nothing else on this machine or your network.',
    confirmRefused:  "Redirects, other ports and cloud metadata addresses stay refused, as do Phantom's own API and proxy ports.",
    authorised:      'Authorised: {target}. Changing the host or port asks again.',
    confirmed:       'Confirmed',
    allow:           'Allow {target}',
    credential:      'Credential',
    credentialHint:  "Encrypted with Phantom's configuration key and kept in the backend. Never sent to the interface again and never readable over MCP.",
    secretSet:       'Set. Paste a new one to replace it.',
    secretSetEnds:   'Set, ends in {last4}. Paste a new one to replace it.',
    apiKey:          'API key',
    apiKeyOptional:  'API key (optional)',
    keepKey:         'Leave empty to keep it',
    pasteKey:        'Paste the key',
  },

  grants: {
    title: 'Permissions',
    hint:  "The functions the model can call are Phantom's own capabilities, limited to these grants. In a conversation it works in that conversation's workspace, and may create new workspaces when granted. Read only is the default.",
  },

  limits: {
    model:            'Model',
    modelHint:        'The default for new conversations; each conversation can pick another.',
    defaultModel:     'Default model',
    pickFromList:     'Pick from the list',
    typeInstead:      'Type it instead',
    refresh:          'Refresh',
    modelPlaceholder: 'e.g. gpt-4o-mini, llama3.1:8b',
    notListed:        '{model} (not listed)',
    waitingLocal:     'Allow the host and port above and the models are listed here.',
    waitingRemote:    'Enter the base URL and key above and the models are listed here.',
    listing:          'Asking the provider for its models…',
    contextLimit:     'Context limit',
    contextHint:      "Tokens; blank for the model's.",
    maxOutput:        'Max output',
    maxOutputHint:    'Tokens per answer.',
    timeout:          'Timeout',
    timeoutHint:      'Seconds.',
    pricing:          'Pricing and budgets',
    pricingHint:      'Pricing only estimates costs; usage always shows the tokens the provider reported. A budget stops a conversation before a call could exceed it.',
    priceIn:          'Input, $ per million tokens',
    priceOut:         'Output, $ per million tokens',
    notPriced:        'Not priced',
    perConversation:  'Tokens per conversation',
    perDay:           'Tokens per day',
    noBudget:         'No budget',
  },

  problems: {
    name:    'Name the provider',
    baseUrl: 'Enter a full http(s) base URL',
    https:   'Remote providers use https',
    confirm: 'Confirm {host}:{port}',
    key:     'Paste the API key',
  },

  test: {
    notTested:        'Not tested yet',
    connected:        'Connected',
    failed:           'Test failed',
    auth:             'The provider refused the credential',
    rate_limit:       'Rate limited by the provider',
    unavailable:      'Could not reach the provider',
    invalid_model:    'Unknown model',
    context_exceeded: 'Context exceeded',
    interrupted:      'The connection was interrupted',
    bad_request:      'The provider refused the request',
    egress_refused:   'Blocked by the egress guard',
  },

  format: {
    thousands: '{n}k',
    millions:  '{n}M',
    estimate:  '≈ ${n}',
  },

  usage: {
    title:      'Usage',
    intro:      'Tokens are what the providers reported. Costs are estimates from your pricing, shown apart.',
    period:     'Period',
    today:      'Today',
    days:       '{count} day | {count} days',
    byProvider: 'Provider',
    byDay:      'Day',
    byConvo:    'Conversation',
    actual:     'Actual tokens',
    line:       '{input} in · {output} out · {count} call | {input} in · {output} out · {count} calls',
    estimated:  'Estimated cost',
    unpriced:   '{count} call without pricing not included | {count} calls without pricing not included',
    allPriced:  'Every call priced',
    groupBy:    'Group by',
    calls:      'Calls',
    in:         'In',
    out:        'Out',
    estimate:   'Estimated',
    empty:      'No provider calls in this period.',
  },
}

export default providers
