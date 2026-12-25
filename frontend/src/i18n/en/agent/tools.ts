/**
 * English: tool activity in plain words. A tool name becomes a verb and
 * an object noun (`note_list` → "List notes"); each noun has the form
 * used as a target ("request #812"), after a verb ("Read note") and
 * after a verb of many ("List notes"), so languages with cases can
 * decline it. Also step states, durations and the group summary.
 */

const tools = {
  tools: {
    label:       '{verb} {noun}',
    running:     '{label} · {target}',
    used:        'Used {count} tool | Used {count} tools',
    earlier:     '{count} earlier step | {count} earlier steps',
    usedFailed:  '{used} · {count} failed',
    statusWith:  '{status}: {state}',
    arguments:   'Arguments',
    copyArgs:    'Copy arguments',
    argsCopied:  'Arguments copied',
    result:      'Result',
    copyResult:  'Copy result',
    resultDone:  'Result copied',
    resultState: 'Result · {state}',
    noDetail:    'The tool reported no detail.',

    status: {
      running: 'Running',
      ok:      'Done',
      failed:  'Failed',
      denied:  'Denied',
      idle:    'No result',
    },

    activity: {
      toolCall:         'Tool',
      toolResult:       'Result',
      progress:         'Progress',
      attachment:       'Attached',
      approvalResponse: 'Decision',
    },

    duration: {
      ms:  '{n} ms',
      s:   '{n} s',
      min: '{n} min',
    },

    verbs: {
      read:   'Read',
      list:   'List',
      search: 'Search',
      create: 'Create',
      add:    'Add',
      update: 'Update',
      set:    'Set',
      delete: 'Delete',
      remove: 'Remove',
      send:   'Send',
      run:    'Run',
      start:  'Start',
      stop:   'Stop',
      export: 'Export',
      import: 'Import',
    },

    nouns: {
      flow:    { target: 'request', of: 'request', many: 'requests' },
      flows:   { target: 'requests', of: 'requests', many: 'requests' },
      workspace:   { target: 'research', of: 'research', many: 'research' },
      note:    { target: 'note', of: 'note', many: 'notes' },
      asset:   { target: 'asset', of: 'asset', many: 'assets' },
      finding: { target: 'finding', of: 'finding', many: 'findings' },
      report:  { target: 'report', of: 'report', many: 'reports' },
      scan:    { target: 'scan', of: 'scan', many: 'scans' },
      workflow: { target: 'workflow', of: 'workflow', many: 'workflows' },
    },
  },
}

export type AgentToolsMessages = typeof tools

export default tools
