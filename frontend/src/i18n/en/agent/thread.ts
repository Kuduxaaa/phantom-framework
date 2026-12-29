/**
 * English: the conversation thread. Turns and their delivery notes,
 * messages not stored yet, reply actions, reasoning, approval cards,
 * tasks and the working line.
 */

const thread = {
  thread: {
    label: 'Conversation',
  },

  turn: {
    you:        'You, {time}',
    retry:      'Retry',
    agentError: 'The agent reported an error.',
    again:      'Try again',
    againText:  'Please try again.',
    edit:       'Edit message',
    editLabel:  'Edit your message',
    editNote:   'Saving removes everything after this message and answers it again.',
    editCancel: 'Cancel',
    editSave:   'Save and resend',
    writing:    'Writing',
    gap:        'Part of this reply was missed; the full text appears when it completes.',
  },

  evidence: {
    label:    'Evidence check',
    checking: 'Checking cited evidence…',
    found:    '{count} cited, found here',
    missing:  '{count} cited, not found here: treat as unverified',
    failed:   'Cited evidence could not be checked',
  },

  pending: {
    label:   'Your message, not stored yet',
    sending: 'Sending…',
    notSent: 'Not sent · {error}',
    retry:   'Retry',
    discard: 'Discard',
  },

  delivery: {
    waiting:    'Sent · waiting for the agent to pick it up',
    next:       'Sent · read after the current step',
    queued:     'Queued · sends when the agent connects',
    failedWith: 'Not delivered · {reason}',
    failed:     'Not delivered',
  },

  reply: {
    actions:    'Reply actions',
    copied:     'Copied',
    copyMd:     'Copy as Markdown',
    copyReply:  'Copy reply as Markdown',
    quote:      'Quote in the composer',
    quoteReply: 'Quote reply in the composer',
  },

  reasoning: {
    thinking:   'Thinking',
    thoughtFor: 'Thought for {time}',
    thought:    'Thought',
  },

  approval: {
    aria:           'Approval request: {title}',
    needed:         'Approval needed',
    request:        'Approval request',
    changes:        'What will change',
    touches:        'Touches',
    scope:          'Scope',
    grant:          'Grant',
    note:           'Note',
    approve:        'Approve',
    deny:           'Deny',
    stop:           'Stop agent',
    stopHint:       'Deny this and end the work it was doing',
    details:        'Details',
    less:           'Hide details',
    always:         'Always allow this tool',
    alwaysHint:     'Approve, and stop asking about "{title}" in this conversation. Every other tool still asks.',
    expiring:       'expiring',
    expiresSeconds: 'expires in {n} s',
    expiresMinutes: 'expires in {n} min',
    expiresHours:   'expires in {n} h',
    grantLine:      '{resource} · {action}',

    states: {
      pending:  'Waiting for you',
      approved: 'Approved',
      denied:   'Denied',
      expired:  'Expired',
    },

    actions: {
      read:    'read',
      create:  'create',
      update:  'change',
      delete:  'delete',
      export:  'export',
      execute: 'run',
    },
  },

  task: {
    plan:   'Plan',
    step:   { pending: 'to do', running: 'in progress', done: 'done', skipped: 'skipped', failed: 'failed' },
    aria:        'Task {action}: {line}',
    resume:      'Resume',
    resumeLabel: 'Resume task',
    pause:       'Pause',
    pauseLabel:  'Pause task',
    cancel:      'Cancel',
    cancelLabel: 'Cancel task',

    states: {
      queued:           'Queued',
      delivered:        'Picked up',
      running:          'Running',
      awaitingApproval: 'Waiting for approval',
      paused:           'Paused',
      completed:        'Done',
      failed:           'Failed',
      cancelled:        'Cancelled',
      expired:          'Expired',
    },
  },

  working: {
    label: 'Working',
    slow:  'Still nothing back. If {name} runs in a terminal, it may be waiting there for you to allow a tool, such as phantom_reply.',
  },
}

export type AgentThreadMessages = typeof thread

export default thread
