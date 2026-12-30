/**
 * English: the command palette, its groups and the generic commands
 * (navigation, creation, proxy control, jumps).
 */

const palette = {
  label:       'Command palette',
  placeholder: 'Search or run a command…',
  input:       'Search or run a command',
  results:     'Commands',
  empty:       'No commands match "{query}"',
  navigate:    'navigate',
  select:      'select',
  count:       '{count} results',

  groups: {
    navigate: 'Navigate',
    actions:  'Actions',
    jump:     'Jump to',
  },

  go: {
    overview:   'Go to Overview',
    scope:      'Go to Scope',
    scopeSub:   'What may be tested: hosts, ports and exclusions',
    rules:      'Go to Engagement rules',
    rulesSub:   'Limits, test accounts and data policy',
    targets:    'Go to Targets',
    recon:      'Go to Recon',
    programs:   'Go to Programs',
    browser:    'Go to Browser',
    scans:      'Go to Scans',
    autopilot:  'Go to Autopilot',
    plans:      'Go to Plans',
    signatures: 'Go to Signatures',
    skills:     'Go to Skills',
    files:      'Go to Files',
    payloads:   'Go to Payloads',
    notes:      'Go to Notes',
    reports:    'Go to Reports',
    settings:   'Go to Settings',
    proxy:      'Go to Proxy',
    decoder:    'Open Decoder',
    decoderSub: 'Offline encoding and JWT inspection',
  },

  actions: {
    newSignature:  'Create new signature…',
    newTarget:     'Add new target…',
    newScan:       'Run new scan…',
    newFinding:    'Record a finding…',
    stopCapture:   'Stop proxy capture',
    startCapture:  'Start proxy capture',
    detailBeside:  'History: show request detail beside the table',
    detailBelow:   'History: show request detail below the table',
    historyLayout: 'Proxy history layout',
  },

  jump: {
    target:    'target · {count} findings',
    finding:   'finding · {severity}',
    tag:       'Tag: {name}',
    tagSub:    'tag · {count} tagged',
    signature: 'signature · v{version}',
    note:        'note',
    untitled:    'Untitled note',
    requests:    'Requests with "{query}"',
    requestsSub: 'proxy history',
  },
}

export type PaletteMessages = typeof palette

export default palette
