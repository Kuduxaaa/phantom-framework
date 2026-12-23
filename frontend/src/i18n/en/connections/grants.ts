/**
 * English: the grant matrix (resources, actions, cell names), the
 * permission presets and the short access summary of a grant set.
 * Preset names come from the backend too; these are keyed by preset key.
 */

const grants = {
  matrixLabel:   'Grants per resource and action',
  resource:      'Resource',
  destructive:   'Destructive: grant with care',
  destructiveSr: '(destructive)',
  notApplicable: 'Not applicable',
  cell:          '{resource}: {action}',

  actions: {
    read:    'read',
    create:  'create',
    update:  'update',
    delete:  'delete',
    export:  'export',
    execute: 'execute',
  },

  short: {
    read:    'read',
    create:  'new',
    update:  'edit',
    delete:  'del',
    export:  'exp',
    execute: 'exec',
  },

  resources: {
    vault_meta:      { label: 'Workspaces',          hint: 'Create and delete workspaces, change scope; targets, scans' },
    http_evidence:   { label: 'HTTP evidence',   hint: 'Proxy history, bodies, WebSocket frames, HAR; delete clears and prunes' },
    notes:           { label: 'Notes',           hint: 'Research notes, folders, revisions' },
    files:           { label: 'Files',           hint: 'Workspace files: upload, read, edit, revisions, trash' },
    skills:          { label: 'Skills',          hint: 'Research methods agents can read; only you create or change them' },
    findings:        { label: 'Findings',        hint: 'Findings and their evidence' },
    payloads:        { label: 'Payloads',        hint: "The workspace's payload collections" },
    payloads_global: { label: 'Global payloads', hint: 'The library shared by every workspace' },
    reports:         { label: 'Reports',         hint: 'Drafting, comments; update finalises or reopens, export makes the file' },
    workspace:       { label: 'Workspace',       hint: 'Tags, bookmarks, views, Repeater tabs, comparisons, assets' },
    sensitive:       { label: 'Sensitive data',  hint: 'Unmasked secrets, when your redaction policy allows' },
    testing:         { label: 'Active testing',  hint: 'Replay, Repeater send, intercept, scans, Intruder' },
    bridge:          { label: 'Agent Bridge',    hint: 'Conversations, messages, tasks; execute: control the interface (open, highlight, navigate)' },
  },

  cells: {
    bridgeExecute:      'Control the interface (open, highlight, navigate)',
    vaultMetaCreate:    'Create workspaces',
    vaultMetaUpdate:    'Change workspaces and their scope',
    vaultMetaDelete:    'Delete workspaces',
    httpEvidenceDelete: 'Delete, clear and prune history',
    reportsUpdate:      'Write reports, finalise and reopen them',
    reportsExport:      'Export reports',
  },

  presets: {
    label:     'Preset',
    custom:    'Custom',
    customOn:  'Edited by hand in the matrix below.',

    read_only: {
      label:       'Read only',
      description: 'Reads research data in every workspace; changes nothing.',
    },

    research_assistant: {
      label:       'Research assistant',
      description: 'Reads, writes notes, files, findings, payloads, tags, bookmarks and views, and controls the interface. No testing, no deletes.',
    },

    testing_partner: {
      label:       'Testing partner',
      description: 'A research assistant that also drafts reports and tests in scope: Repeater, Intruder and scans. No unmasked secrets, scope changes or deletes.',
    },

    report_drafting: {
      label:       'Report drafting',
      description: 'Reads, drafts reports and notes and triages findings. No testing, no deletes.',
    },

    full_access: {
      label:       'Full access',
      description: 'Everything: active testing, unmasked secrets, workspace and scope changes, deleting history, finalising and exporting reports.',
    },
  },

  summary: {
    noAccess:      'No access',
    custom:        'Custom · {count} grant | Custom · {count} grants',
    customNotable: 'Custom · {count} grant · {notable} | Custom · {count} grants · {notable}',
    testing:       'testing',
    secrets:       'secrets',
    deletes:       'deletes',
  },
}

export default grants
