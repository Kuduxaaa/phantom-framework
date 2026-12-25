/**
 * English: the Agent page and panel frame. The panel header, the page
 * header, the sidebar of conversations, the "Sees" line, the start and
 * empty states, the sharing confirmation, open work, the agent's
 * palette commands and its toasts.
 */

const page = {
  panel: {
    label:           'Agent panel',
    resize:          'Resize agent panel',
    switch:          'Switch conversation',
    newConversation: 'New conversation',
    recent:          'Recent',
    openPage:        'Open in the Agent page (G A)',
    openPageLabel:   'Open in the Agent page',
    close:           'Close (Ctrl+.)',
    closeLabel:      'Close agent panel',
  },

  conversation: {
    untitled:      'New conversation',
    titleField:    'Conversation title',
    actions:       'Conversation actions',
    agentRemoved:  'Agent removed',
    noMessages:    'no messages',
    sharingPaused: 'Context sharing paused',
    archived:      'This conversation is archived.',
    restore:       'Restore',
  },

  sidebar: {
    title:           'Agent',
    newConversation: 'New conversation',
    search:          'Search conversations',
    pinned:          'Pinned',
    recent:          'Recent',
    archived:        'Archived',
    agents:          'Agents',
    nothingMatches:  'Nothing matches.',
    allPinned:       'Everything here is pinned.',
    noneYet:         'None yet here.',
    nothingArchived: 'Nothing archived.',
    newWith:         'New conversation with {name} · {status} · {limits}',
    connect:         'Connect an agent in Settings',
    footer:          '{count} conversation | {count} conversations',
  },

  status: {
    disconnected: 'disconnected',
    connecting:   'connecting',
    connected:    'connected',
    degraded:     'degraded',
    expired:      'expired',
    revoked:      'revoked',
  },

  protocol: {
    provider:      'Model provider ({mode}): streamed replies, functions you approve',
    mcp:           'MCP only: checks for messages',
    bridgeStreams: 'Bridge: live messages, streamed replies',
    bridge:        'Bridge: live messages',
  },

  modes: {
    local:  'local',
    remote: 'remote',
  },

  sees: {
    label:       'Sees',
    notShared:   'Not shared with the agent',
    notUpdated:  'not updated',
    pausedTitle: 'The agent cannot read this window while sharing is paused',
    sharing:     'Sharing this view',
    paused:      'View not shared',
    hintNew:     'New conversations share the view; pause it once the conversation exists',
    hintOn:      'The agent reads what this window shows, by reference. Click to pause.',
    hintOff:     'Sharing is paused: the agent cannot read this window. Click to share.',
  },

  start: {
    question:       'What should we test?',
    providerLocal:  'Runs on your machine or network.',
    providerRemote: 'Runs over the internet.',
    providerNote:   'Actions wait for your approval.',
    providerBypass: 'Actions run without asking.',
    connected:      'Connected now.',
    queued:         'Not connected: your messages wait in the queue and send when it connects.',
    limits:         '{limits}.',
    seesSelf:       'It reads objects by reference, never bodies. Mention them with {code} or attach them from any menu.',
    sees:           'It sees {what}, by reference, never bodies. Mention objects with {code} or attach them from any menu.',
  },

  empty: {
    title: 'Who should do the work?',
    body:  'Connect a model and tell it what you need. The key is stored on this machine and only sent to the provider.',
  },

  connect: {
    providers: 'Model providers',
    key:       'API key',
    local:     'Runs on this machine',
    other:     'Another provider',
    otherHint: 'Address and API key',
    address:   'Address',
    apiKey:    'API key',
    paste:     'Paste the key',
    apiKeyOptional: 'API key (optional)',
    noKey:     'Not needed for most local servers',
    allowText: 'Phantom will talk to {target}, and to nothing else there.',
    allow:     'Allow',
    looking:   'Looking for models…',
    model:     'Model',
    modelName: 'Name of the model',
    residencyLocal:  'On your machine or network. Your traffic, findings and anything you ask about go only to {target} and never leave it.',
    residencyRemote: 'Remote service. Your traffic, findings and anything you ask about are sent to {target} over the internet.',
    access: {
      title:    'What may it do?',
      read:     'Only look',
      readText: 'Reads your research and answers. Changes nothing.',
      help:     'Help with the work',
      helpText: 'Also writes notes, findings and reports, and tests in scope: Repeater, Intruder, scans. Asks you before each one; never deletes.',
      full:     'Everything',
      fullText: 'Works on its own and never asks. Also sees secrets, changes scope and deletes.',
    },
  },

  first: {
    label:     'First things to ask',
    plan:      'Where should I start with {domain}? Make a short plan.',
    target:    'I want to test a new site. What do you need from me first?',
    traffic:   'How do I capture traffic from my browser? Take me through it.',
    abilities: 'What can you do for me here, and what will you ask me before doing?',
  },

  share: {
    aria:             'What {name} will receive',
    sensitive:        'Sensitive references attached',
    local:            'Local',
    leaves:           'Leaves this machine',
    context:          'Context',
    thisWindow:       'This window',
    masked:           ', credentials masked',
    nothing:          'Nothing from this window',
    attached:         'Attached',
    notGranted:       ' · not granted',
    sensitiveRef:     ' · sensitive',
    noRefs:           'No references',
    functions:        'Functions',
    functionsLine:    '{offered} it may call; {ask}',
    waitApproval:     '{count} wait for your approval | {count} wait for your approval',
    allReadOnly:      'all read-only',
    confirmSensitive: 'Confirming also approves sending the {count} sensitive reference above. | Confirming also approves sending the {count} sensitive references above.',
    sendWith:         'Send with them',
  },

  evidencePanel: {
    aria:     'Evidence: {count} objects, {missing} cited but not found',
    count:    'Evidence · {count}',
    title:    'Evidence',
    lead:     'Everything this conversation rests on: what the replies cite, checked against what is stored, and what you attached.',
    missing:  'cited, not here',
    cited:    'cited {count}×',
    attached: 'attached by you',
  },

  openWork: {
    aria:     '{count} open: tasks and approvals',
    count:    '{count} waiting',
    running:  '{count} running',
    title:    'Open work',
    approval: 'Approval: {operation}',
  },

  commands: {
    goAgent:         'Go to Agent',
    showPanel:       'Show agent panel',
    hidePanel:       'Hide agent panel',
    newConversation: 'New conversation',
    newSub:          'With the agent working here',
    summarise:       'Summarise the research with the agent',
    summariseSub:    'Findings, coverage, open questions, next steps, with evidence',
    attachSelected:  'Attach {count} selected to conversation | Attach {count} selected to conversation',
    attachOpen:      'Attach what is open to conversation',
    pauseShare:      'Pause sharing this view with the agent',
    share:           'Share this view with the agent',
  },

  toasts: {
    connectFirst:   'Connect an agent first: Settings → Connections',
    filesUnread:    'Saved to Files. The agent reads text files only, so it will not see what is inside it. | Saved to Files. The agent reads text files only, so it will not see what is inside them.',
    cannotOpen:     '{what} cannot be opened from a conversation yet',
    couldNotSend:   'Could not send',
    couldNotLoad:   'Could not load agents',
    replyComplete:  'Reply complete: {text}',
    contextRefused: 'The context was refused',
  },
}

export type AgentPageMessages = typeof page

export default page
