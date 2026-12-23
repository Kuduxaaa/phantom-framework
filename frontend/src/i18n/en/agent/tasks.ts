/**
 * English: the ready tasks behind "Ask agent" on a finding and a request.
 */

const tasks = {
  tasks: {
    ask:       'Ask agent',
    review:    'You see the message before it is sent.',
    verify:    'Check that it is real',
    triage:    'Judge how severe it is',
    report:    'Write the report',
    fix:       'Explain the fix',
    explain:   'Explain this request',
    inspect:   'Look for problems',
    otherUser: 'Try it as another user',
    own:       'Ask something else…',
  },
}

export type AgentTasksMessages = typeof tasks

export default tasks
