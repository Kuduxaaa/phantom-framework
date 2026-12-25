/**
 * English: the composer and what it attaches. The message field, the
 * agent and model pickers, reference chips with the names of object
 * kinds, and the pieces of the "Sees" line (page names, selection,
 * filters).
 */

const composer = {
  composer: {
    placeholder:    'Message {name}',
    placeholderAny: 'Message the agent',
    placeholderRun: 'Add a direction, or Esc to stop',
    attached:       'Attached',
    add:            'Add files or a mention',
    upload:         'Upload files',
    mention:        'Mention an object',
    uploading:      'Uploading {name}…',
    stopTitle:      'Stop the running task (Escape)',
    stop:           'Stop',
    sendTitle:      'Send (Enter) · new line (Shift+Enter)',
    send:           'Send',
    editorLabel:    'Message to the agent',
    theAgent:       'the agent',
  },

  mode: {
    title:       'Approvals',
    stopBypass:  'Ask before changes again',
    aria:        'Approvals: {mode}',
    ask:         'Required',
    askHint:     'Everything except reading waits for your approval.',
    standing:    'Except {count} kind of call you allowed for this model in Settings. | Except {count} kinds of calls you allowed for this model in Settings.',
    allowed:     'Not asked for here: {tools}. Choose this to ask again.',
    allowedChip: 'Always: {tools}',
    askAgain:    'Ask for these again',
    bypass:      'Off',
    bypassClick: 'Click to be asked again.',
    bypassHint:  'The agent uses everything it was granted, scans and attacks included. Scope and limits still apply.',
  },

  picker: {
    choose:       'Choose an agent',
    none:         'No agent',
    talkTo:       'Talk to',
  },

  skills: {
    button:    'Skills',
    aria:      'Pick skills for this message',
    suggested: 'Suggested for this view',
    all:       'Skills that are on',
    none:      'No skills are on here.',
    loading:   'Loading skills…',
    manage:    'Manage skills…',
  },

  skillsUsed: {
    count:   '{count} skill | {count} skills',
    aria:    'Skills the agent loaded in this conversation: {count}',
    title:   'Loaded in this conversation',
    core:    'method',
    section: 'section {name}',
    meta:    'summary',
    tokens:  '{count} token | {count} tokens',
  },

  model: {
    select:       'Select model',
    aria:         'Model: {name}',
    choose:       'Choose a model',
    listing:      'Listing models…',
    none:         'No models listed',
    couldNotList: 'Could not list models',
    search:       'Search models',
    noMatch:      'No model matches',
    context:      '{size} context',
    refresh:      'Refresh the list',
    local:        'Runs on this machine',
    remote:       'Runs on a remote server',
  },

  refs: {
    number:   '{kind} #{id}',
    open:     'Open {what}',
    openWith: 'Open {what}: {description}',
    remove:   'Remove {what}',
  },

  kinds: {
    flow:              'Request',
    finding:           'Finding',
    target:            'Target',
    note:              'Note',
    scan:              'Scan',
    payloadCollection: 'Payloads',
    attack:            'Attack',
    repeater:          'Repeater',
    repeaterTab:       'Repeater tab',
    comparison:        'Comparison',
    asset:             'Asset',
    report:            'Report',
    reportSection:     'Section',
    file:              'File',
    wsSession:         'WebSocket',
    wsFrame:           'Frame',
    task:              'Task',
    workspace:         'Research',
    skill:             'Skill',
  },

  pages: {
    history:       'History',
    intercept:     'Intercept',
    repeater:      'Repeater',
    intruder:      'Intruder',
    comparer:      'Comparer',
    decoder:       'Decoder',
    websockets:    'WebSockets',
    timeline:      'Timeline',
    proxySettings: 'Proxy settings',
    rules:         'Match rules',
    workspace:     'Overview',
    targets:       'Targets',
    findings:      'Findings',
    assets:        'Assets',
    skills:        'Skills',
    files:         'Files',
    workflows:     'Workflows',
    scans:         'Scans',
    signatures:    'Signatures',
    payloads:      'Payloads',
    notes:         'Notes',
    reports:       'Reports',
    settings:      'Settings',
    agent:         'Agent',
    tags:          'Tag',
  },

  context: {
    open:        '{kind} #{id}',
    selected:    '{count} selected',
    characters:  '{count} characters selected | {count} characters selected',
    filter:      'filter {key}={value}',
    moreFilters: '{count} more filters | {count} more filters',
    rows:        '{count} rows | {count} rows',
  },
}

export type AgentComposerMessages = typeof composer

export default composer
