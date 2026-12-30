/**
 * English: the Plans page, a read-only view of operation plans.
 */

const plans = {
  title:   'Plans',
  hint:    'What an operation set out to do, what it can do now, and what it proved. Agents write plans; this page only reads them.',
  empty:   'No plans yet',
  emptyHint: 'A plan appears here when an agent commits one, from a playbook or from static sinks.',
  unnamed: 'Plan #{id}',
  target:  'Target #{id}',
  revision: 'revision {n}',
  objectives: '{done} of {total} done',
  state: {
    empty:  'Empty',
    won:    'Goal reached',
    done:   'Finished',
    active: 'Running',
    ready:  'Ready to go on',
    stuck:  'Stuck',
  },
  facts: {
    objectives: 'Objectives',
    completed:  'Completed',
    proven:     '{n} proven',
    active:     'In progress',
    ready:      'Ready now',
    blocked:    'Blocked',
    severity:   'Worst severity',
    none:       'None yet',
  },
  ready: {
    title:    'Ready now',
    hint:     'Objectives whose prerequisites hold; the next ones to be dispatched.',
    none:     'Nothing is ready.',
    inputs:   'builds on {count} fact | builds on {count} facts',
    produces: 'records {list}',
  },
  graph: {
    title: 'Objectives',
    needs: 'after {list}',
  },
  status: {
    pending:   'Pending',
    blocked:   'Blocked',
    active:    'In progress',
    completed: 'Completed',
    cancelled: 'Cancelled',
  },
  outcome: {
    finding:         'Finding',
    'no-finding':    'No finding',
    'objective-met': 'Objective met',
  },
  paths: {
    title:    'Attack paths',
    hint:     'Findings that feed one another, as one chain.',
    none:     'No chain yet: no finding has built on another.',
    steps:    '{count} step | {count} steps',
    via:      'via {list}',
    reach:    'The deepest path runs from {first} to {last}.',
    complete: 'It is a complete chain, from the way in to impact.',
    partial:  'It is not a complete chain yet.',
  },
}

export type PlansMessages = typeof plans

export default plans
