/**
 * English: the app shell. The navigation rail and its tooltips, the
 * sidebar frame, the vault switcher, the offline state, toasts and the
 * small shared pieces with text of their own (row confirmation, inline
 * editor, selection menu, filter lists).
 */

const shell = {
  skip: 'Skip to content',

  nav: {
    label:      'Primary navigation',
    home:       'Phantom home',
    vaults:     'Overview',
    proxy:      'Proxy',
    targets:    'Targets',
    scans:      'Scans',
    findings:   'Findings',
    assets:     'Assets',
    recon:      'Recon',
    signatures: 'Signatures',
    skills:     'Skills',
    files:      'Files',
    payloads:   'Payloads',
    notes:      'Notes',
    reports:    'Reports',
    agent:      'Agent',
    workflows:  'Workflows',
    settings:   'Settings',
    planned:    '{label} · planned',
  },

  group: {
    added:      'Added',
    discovered: 'Discovered',
    recon:      'Recon',
    library:    'Library',
    signatures: 'Signatures',
    skills:     'Skills',
    payloads:   'Payloads',
  },

  halt: {
    title:    'Emergency stop is on',
    since:    'since {time}',
    hint:     'No scan, attack, Repeater send or replay reaches a target. Capture goes on.',
    resume:   'Resume active work',
    resumed:  'Active work allowed again; paused attacks stay paused',
    stop:     'Stop all active work',
    stopSub:  'Cancel scans and recon, pause attacks, cancel sends',
    stopped:  'Everything active was stopped',
  },

  shortcuts: {
    title:       'Keyboard shortcuts',
    description: 'Every key the interface answers to. Press ? anywhere outside a text field to open this.',
    filter:      'Filter shortcuts',
    none:        'No shortcut matches',
    goTo:        'Go to {page}',
    palette:     'Command palette',
    sidebar:     'Show or hide the sidebar',
    agent:       'Show or hide the agent panel',
    sheet:       'Keyboard shortcuts',
    escape:      'Close what is open, or go back',
    move:        'Move through a list',
    open:        'Open the focused row',
    menu:        "Open the focused row's menu (or the Menu key)",
    rename:      'Rename the focused row',
    delete:      'Delete the focused row, confirmed in place',
    save:        'Save a note, report section or file',
    find:        'Find in a request or response',
    layout:      'History: detail below or beside the table',
    groups: {
      general:  'General',
      navigate: 'Pages (G, then the key)',
      lists:    'Lists and rows',
      editing:  'Editing',
    },
  },

  rail: {
    settingsAttention: 'Settings · {state}',
    showSidebar: 'Show sidebar',
    hideSidebar: 'Hide sidebar',
    showAgent:   'Show agent panel',
    hideAgent:   'Hide agent panel',
    palette:     'Search and commands',
    proxyOff:    'Proxy stopped · click to capture',
    proxyHere:   'Capturing on {address} · click to stop',
    proxyOther:  'Capturing into another workspace · click to capture here',
  },

  table: {
    loading: 'Loading',
    failed:  "Couldn't load this list",
  },

  channels: {
    actionStart: 'click to start capture here',
    actionStop: 'click to stop capture',
    actionMove: 'click to capture here instead',
    overview: 'Overview',
    manage: 'Rename or delete in Workspaces',
    proxyOn: 'Proxy running',
    live: 'live',
    proxyOffShort: 'Proxy stopped',
    proxyElsewhere: 'Capturing elsewhere',
  },

  list: {
    filter: 'Filter',
    clear:  'Show everything',
    hide: 'Hide this list',
    show: 'Show the {title} list',
  },
  sidebar: {
    pin:           'Pin to the sidebar',
    unpin:         'Unpin from the sidebar',
    unfoldHint:    'Double-click to show the sidebar',
    pageList:      'Show the list',
    more:          'More',
    conversations: 'Conversations',
    appearance:    'Appearance',
    light:         'Light',
    dark:          'Dark',
    system:        'Match the system',
    shortcuts:     'Keyboard shortcuts',
    label:      'Sidebar',
    find:       'Search',
    dragToShow: 'Drag to show sidebar',
    resize:     'Resize the sidebar',
  },

  vaults: {
    title:  'Switch workspace',
  },

  offline: {
    title: "Phantom can't reach its backend",
    hint:  '{error}. Start it with phantom, or with python run.py from a copy of the repository.',
  },

  toast: {
    dismiss: 'Dismiss',
  },

  confirm: {
    keep: 'Keep',
  },

  prose: {
    hint: 'Ctrl+Enter to save · Esc to cancel',
  },

  composer: {
    close:  'Close',
  },

  newVault: {
    domain:      'Domain',
    domainHint:  'A domain or an IP address. Paste a whole link if that is easier; a port in it limits the scope to that port.',
    scope:       'Scope',
    scopeHint:   'One host, {pattern}, IP or CIDR range per line; add :port to allow only that port. Exclusions win. Left empty, the target domain and its subdomains are in scope.',
    inScope:     'In scope',
    outOfScope:  'Out of scope',
    failed:      'Cannot save the domain',
  },

  choice: {
    recommended: 'Recommended',
  },

  filter: {
    all: 'All',
  },

  selection: {
    copy:         'Copy selection',
    copied:       'Copied selection',
    decoder:      'Send to Decoder',
    agent:        'Ask the agent about this',
    addScope:     'Add {host} to scope',
    removeScope:  'Remove {host} from scope',
    exclude:      'Exclude from scope',
    maskedSecret: 'The selection contains a hidden secret. Reveal secrets first, then select again.',
  },
}

export type ShellMessages = typeof shell

export default shell
