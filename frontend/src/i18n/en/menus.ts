/**
 * English: row menus (`utils/menus/*`). `common` holds the items every
 * object kind shares; each kind keeps its own wording under its name.
 */

const menus = {
  common: {
    open:          'Open',
    rename:        'Rename',
    duplicate:     'Duplicate',
    copyLink:      'Copy link',
    attach:        'Attach to conversation',
    openInBrowser: 'Open in browser',
    archive:       'Archive',
    restore:       'Restore',
    pin:           'Pin',
    unpin:         'Unpin',
    delete:        'Delete…',
    close:         'Close',
    cancel:        'Cancel',
    export:        'Export',
  },

  vault: {
    openActive: 'Open (active workspace)',
    switchTo:   'Switch here',
    domain:     'Copy program domain',
    program:    'Open program page',
    delete:     'Delete workspace…',
  },

  conversation: {
    pauseSharing: 'Pause context sharing',
    shareAgain:   'Share this view again',
  },

  target: {
    scan:   'Run scan…',
    rescan: 'Re-scan with last engines…',
    copy:   'Copy identifier',
  },

  finding: {
    status:   'Status',
    severity: 'Severity',
    retest:   'Re-test…',
    url:      'Copy URL',
  },

  enums: {
    suspected:      'Suspected',
    new:            'New',
    triaging:       'Triaging',
    validated:      'Validated',
    reported:       'Reported',
    accepted:       'Accepted',
    resolved:       'Resolved',
    duplicate:      'Duplicate',
    false_positive: 'False positive',
    wont_fix:       'Won’t fix',
    reopened:       'Reopened',
    critical:       'Critical',
    high:           'High',
    medium:         'Medium',
    low:            'Low',
    info:           'Info',
    queued:         'Queued',
    running:        'Running',
    completed:      'Completed',
    paused:         'Paused',
    failed:         'Failed',
    cancelled:      'Cancelled',
  },

  payloads: {
    dupSame:      'Next to this one',
    dupVault:     'For this research',
    dupGlobal:    'Into the global library',
    makeCopy:     'Make a copy',
    hide:         'Hide',
    deleteColl:   'Delete collection…',
    edit:         'Edit',
    copyValue:    'Copy value',
    copyValues:   'Copy {count} value | Copy {count} values',
    selectAll:    'Select all',
    trim:         'Trim whitespace',
    dropEmpty:    'Drop empty values',
    dedupe:       'Remove duplicates',
    delete:       'Delete',
    deleteMany:   'Delete {count} payload | Delete {count} payloads',
    exportLines:  'Text, one per line',
    exportComma:  'Text, comma separated',
    exportTab:    'Text, tab separated',
    exportJson:   'JSON (re-importable)',
    exportCsv:    'CSV with sources',
  },

  proxy: {
    openSetup:   'Open to set up',
    dupDraft:    'Duplicate as draft',
    pause:       'Pause',
    resume:      'Resume',
    allHosts:    'Show all hosts',
    onlyHost:    'Show only this host',
    scanHost:    'Scan {host}…',
    unscope:     'Remove from scope',
    scope:       'Add to scope',
    exclude:     'Exclude from scope',
    copyHost:    'Copy host',
    reopen:      'Reopen closed',
    pinTop:      'Pin to top',
    editNote:    'Edit note…',
    newFinding:  'Create finding from this comparison…',
    pinTraffic:  'Pin to Traffic',
  },

  program: {
    refresh:  'Refresh scope',
    watch:    'Watch',
    unwatch:  'Stop watching',
    vault:    'Open its workspace',
    provider: 'Open on the platform',
    copy:     'Copy program link',
    review:   'Review the change',
    seen:     'Mark seen',
    openReport: 'Open on the platform',
    reportActivity: 'Show its activity',
    copyReport: 'Copy report link',
  },

  bountyAccount: {
    runs: 'Sync record…',
    sync:   'Sync programs',
    reports: 'Sync my reports',
    check:  'Check access',
    token:  'Replace token…',
    remove: 'Remove account…',
  },

  linkedRequest: {
    preview: 'Preview here',
    caption: 'Edit caption',
    copy:   'Copy URL',
    unlink: 'Unlink from the finding',
  },

  duplicate: {
    keep:  'Keep this one',
    merge: 'Merge into the kept one',
  },

  revision: {
    view:    'View',
    restore: 'Restore this version',
    copy:    'Copy text',
  },

  report: {
    submit:     'Submit for review',
    draft:      'Back to draft',
    reopen:     'Reopen as draft',
    export:     'Export technical view',
    exclude:    'Exclude from the report',
    include:    'Include in the report',
    refresh:    'Refresh from the finding',
    up:         'Move up',
    down:       'Move down',
    markdown:   'Markdown (.md)',
    html:       'HTML page (.html)',
    pdf:        'PDF (print dialog)',
    docx:       'Word document (.docx)',
  },

  repository: {
    check:   'Check for update',
    discard: 'Discard update',
    remove:  'Remove repository',
  },

  schedule: {
    run:    'Run now',
    pause:  'Pause',
    resume: 'Resume',
    delete: 'Delete schedule',
  },

  scan: {
    pause:  'Pause',
    resume: 'Resume',
    cancel: 'Cancel scan',
    rerun:  'Re-run with the same settings',
    again:  'Run again…',
    target: 'Show target',
  },

  signature: {
    duplicate: 'Duplicate as custom',
    disable:   'Disable',
    enable:    'Enable',
    copy:      'Copy signature id',
  },

  file: {
    evidence:    'Attach as evidence…',
    openInNotes: 'Open in Notes',
    rename:      'Rename',
    pin:         'Pin',
    unpin:       'Unpin',
    duplicate:   'Duplicate',
    redact:      'Save a redacted copy',
    download:    'Download',
    copyId:      'Copy file id',
    copyHash:    'Copy SHA-256',
    archive:     'Archive',
    unarchive:   'Unarchive',
    trash:       'Move to trash',
    restore:     'Restore',
    purge:       'Delete for good',
  },

  attachment: {
    openFinding: 'Open finding',
    openReport: 'Open report',
    openFile:   'Open file',
    download:   'Download the pinned revision',
    repin:      'Pin the current version',
    note:       'Edit note',
    copyHash:   'Copy SHA-256',
    detach:     'Detach',
  },

  skill: {
    customize:   'Customize (copy to my library)',
    copyToVault: 'Copy here',
    enable:      'Turn on',
    disable:     'Turn off',
    export:      'Export SKILL.md',
    copyId:      'Copy skill id',
  },

  tag: {
    history: 'Show in History',
    colour:  'Colour',
  },

  asset: {
    open:    'Open',
    accept:  'Accept',
    ignore:  'Ignore',
    reset:   'Back to discovered',
    addTarget:  'Add as a target…',
    openTarget: 'Open its target',
    history: 'Show its traffic in History',
    copy:    'Copy value',
    delete:  'Delete asset',
  },

  requestCollection: {
    rename: 'Rename',
    export: 'Export JSON',
    delete: 'Delete collection',
  },

  collectionItem: {
    open:     'Open in Repeater',
    rename:   'Rename',
    moveUp:   'Move up',
    moveDown: 'Move down',
    copy:     'Copy request',
    remove:   'Remove',
  },

  replaceRule: {
    enable:    'Enable',
    disable:   'Disable',
    duplicate: 'Duplicate',
    moveUp:    'Move up',
    moveDown:  'Move down',
    remove:    'Remove',
  },

  oobToken: {
    copy:   'Copy URL',
    open:   'Show requests',
    forget: 'Forget',
  },

  colours: {
    gray:   'Gray',
    red:    'Red',
    orange: 'Orange',
    amber:  'Amber',
    green:  'Green',
    teal:   'Teal',
    blue:   'Blue',
    violet: 'Violet',
    pink:   'Pink',
  },
}

export type MenusMessages = typeof menus

export default menus
