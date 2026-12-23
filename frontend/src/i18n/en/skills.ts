/**
 * English: the Skills page. The library sidebar, the head of a skill, its
 * overview and facts, the SKILL.md source, versions, and the messages of
 * every change.
 */

const skills = {
  title: 'Skills',

  side: {
    new:     'New skill',
    import:  'Import SKILL.md',
    search:  'Name, id or summary…',
    none:    'No skills yet.',
    noMatch: 'No skill matches.',
    off:     'Off',
  },

  filter: {
    all:     'All',
    builtin: 'Built-in',
    global:  'Mine',
    vault:   'Only here',
  },

  scope: {
    builtin: 'Built-in · read-only',
    global:  'Your library',
    vault:   'Your workspace',
  },

  scopeWord: {
    builtin: 'built-in',
    global:  'library',
    vault:   'workspace',
  },

  hero: {
    by:           'by {author}',
    overrides:    'Takes the place of the {scopes} skill with this id',
    on:           'On',
    off:          'Off',
    toggle:       'Skill on',
    inVault:      'here',
    offInLibrary: 'Off in your library',
    customize:    'Customize',
    copyToVault:  'Copy to workspace',
    export:       'Export',
    delete:       'Delete',
    confirm:      'Delete this skill and all its versions? Conversations keep what they used.',
    keep:         'Keep',
    confirmYes:   'Delete skill',
  },

  figures: {
    checks:   'Checks',
    sections: 'Sections',
    versions: 'Versions',
    grants:   'Grants',
  },

  tabs: {
    overview: 'Overview',
    source:   'SKILL.md',
    versions: 'Versions',
  },

  overview: {
    checklist:  'Checklist',
    sections:   'Sections',
    tokens:     '~{count} token | ~{count} tokens',
    flags:      'Flagged instructions',
    flagsHint:  "The scanner found text that tries to change an agent's rules. Read it before you turn the skill on.",
    flagAt:     'line {line} · {location}',
    warnings:   'Warnings',
  },

  facts: {
    appliesTo:    'Applies to',
    modules:      'Modules',
    objects:      'Objects',
    technologies: 'Technologies',
    anyState:     'any state',
    everywhere:   'Offered everywhere',
    needs:        'Needs access to',
    needsHint:    'What the assistant must be allowed to do to follow it. Adding a skill does not allow anything by itself.',
    worksWith:    'Works with',
    unknown:      'unknown capability',
    dependsOn:    'Depends on',
    references:   'References',
    hidden:       'not visible here',
    notFound:     'not found',
    config:       'Settings',
    defaultValue: 'default {value}',
    provenance:   'Provenance',
    author:       'Author',
    origin:       'Origin',
    license:      'License',
    attribution:  'Attribution',
    source:       'Source',
    changes:      'Changes',
  },

  dependency: {
    ok:       'available',
    missing:  'missing',
    conflict: 'no matching version',
    disabled: 'turned off',
  },

  origin: {
    builtin: 'Built-in',
    user:    'You',
    agent:   'Agent',
    import:  'Imported',
  },

  source: {
    readOnly:   'Built-in skills are read-only. Customize one to make your own version.',
    saved:      'Saved',
    unsaved:    'Unsaved changes',
    revert:     'Revert',
    save:       'Save',
    saving:     'Saving…',
    checking:   'Checking…',
    valid:      'Valid',
    problems:   '{count} problem | {count} problems',
    warnings:   '{count} warning | {count} warnings',
  },

  create: {
    title:    'New skill',
    hint:     'Write the skill as a SKILL.md: YAML front matter, then the method in Markdown. It is checked as you type.',
    where:    'Save to',
    global:   'My library',
    vault:    'Your workspace',
    submit:   'Create skill',
    creating: 'Creating…',
    cancel:   'Cancel',
  },

  versions: {
    current:      'Current',
    restoredFrom: 'restored from {number}',
    by:           'by {actor}',
    flagged:      '{count} flagged',
    compare:      'Changes from version {from} to {to}',
    changed:      'Changed: {fields}',
    noChanges:    'The text is the same.',
    pick:         'Pick an older version to see what changed since.',
    restore:      'Restore this version',
    restoring:    'Restoring…',
    single:       'Version {version} is the only one so far, from',
  },

  empty: {
    title: 'No skills yet',
    hint:  'A skill holds research method: instructions, a checklist and the context it applies to. Write one or import a SKILL.md.',
  },

  done: {
    saved:     'Saved {name} as {version}',
    unchanged: 'Nothing changed, so no new version',
    created:   'Created {name}',
    imported:  'Imported {name}',
    deleted:   'Deleted {name}',
    copied:    'Copied {name}; edit it here',
    enabled:   '{name} is on',
    disabled:  '{name} is off',
    restored:  'Restored {name} as {version}',
    idCopied:  'Skill id copied',
    exists:    'A skill with this id is already here. Open it and paste the new text into SKILL.md to save it as a version.',
  },
}

export type SkillsMessages = typeof skills

export default skills
