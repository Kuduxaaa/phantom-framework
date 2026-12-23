/**
 * English: the unified connection rows (kind, status, client, access),
 * their row menu, and the set-up and attention steps of the AI & Agents
 * overview.
 */

const overview = {
  kinds: {
    standard: 'Standard AI',
    bridge:   'Bridge',
  },

  rows: {
    noModel:       'No default model',
    noClient:      'No client yet',
    custom:        'Custom',
    withoutAsking: '{count} without asking',
    limitedVaults: 'limited workspaces',
  },

  status: {
    disabled:     'Disabled',
    revoked:      'Revoked',
    expired:      'Expired',
    connected:    'Connected',
    degraded:     'Degraded',
    disconnected: 'Disconnected',
    waiting:      'Waiting for the first connection',
  },

  menu: {
    test:            'Test connection',
    editPermissions: 'Edit permissions',
    rotate:          'Rotate token and show setup',
    disconnect:      'Disconnect now',
    revoke:          'Revoke…',
  },

  steps: {
    approvals:        '{count} call waits for your approval | {count} calls wait for your approval',
    approvalsText:    'An agent asked to do something beyond reading. Approve or deny it in the conversation.',
    review:           'Review',
    testFailed:       '{name} failed its last test',
    testFailedText:   'Check the key and the address, then test again.',
    testAgain:        'Test again',
  },
}

export default overview
