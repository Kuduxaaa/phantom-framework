/**
 * English: the Access tab (connection list, permissions editor, what
 * runs without asking), the Connections tab and its rows, and the row
 * actions with their confirmations and toasts.
 */

const access = {
  access: {
    list:          'Connection',
    empty:         'Add a connection first; its permissions are set here and when you add it.',
  },

  editor: {
    label:         'Permissions of {name}',
    limited:       'Limited to {count} workspace (set before AI access became global). | Limited to {count} workspaces (set before AI access became global).',
    allowAll:      'Allow every workspace',
    everyProvider: 'Every workspace, including workspaces created later. Approvals appear in the conversation.',
    everyToken:    'Every workspace, including workspaces created later. Changes close its open streams.',
    permissions:   'Permissions',
    permissionsNote: 'Resource by resource',
    saved:         'Saved {name}',
  },

  autoApprove: {
    title:         'Allowed without asking',
    count:         '{on} of {total}',
    none:          'Always asks',
    hint:          'Reading never asks. Anything else, deleting included, waits for your Approve or Deny in the conversation unless it is switched on here.',
    selectAll:     'Select all',
    deselectAll:   'Deselect all',
    allow:         'Allow {key} without asking',
    nothing:       'Nothing beyond reading is granted, so nothing can run without asking.',
  },

  connections: {
    all:           'All {count}',
    standard:      'Standard AI {count}',
    bridge:        'Bridge {count}',
    show:          'Show',
    showRevoked:   'Show revoked',
    revokedCount:  'Show {count} revoked',
    list:          'Connections',
    emptyType:     'Nothing of this type yet.',
  },

  row: {
    active:        'Active {when}',
    noActivity:    'No activity yet',
    edit:          'Edit {name}',
    tokenPrefix:   'Token prefix',
    endpoint:      'Endpoint',
    actions:       'Actions for {name}',
    deleteAsk:     'Delete it? Its key goes, conversations stay.',
    revokeAsk:     'Revoke it? Its next request is refused.',
  },

  actions: {
    testOk:        '{name}: connected, {count} model ({ms} ms) | {name}: connected, {count} models ({ms} ms)',
    testFailed:    '{name}: {reason}',
    removed:       'Removed {name}; its conversations stay',
  },
}

export default access
