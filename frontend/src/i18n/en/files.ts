/**
 * English: the File Explorer. Places and folders, the list and its bulk
 * actions, a file's row, viewers and inspector, and the messages of
 * every change.
 */

const files = {
  title: 'Files',

  place: {
    all:      'All files',
    pinned:   'Pinned',
    recent:   'Recent',
    unfiled:  'Unfiled',
    archived: 'Archived',
    trash:    'Trash',
  },

  side: {
    search:     'Search file names',
    places:     'Places',
    other:      'Other places',
    folders:    'Folders',
    newFolder:  'New folder',
    folderName: 'Folder name',
    noFolders:  'No folders yet. Folders are shared with Notes.',
    showFiles:  'Show its files',
    starter:    'Add the usual folders',
    upload:     'Upload',
    newFile:    'New file',
    count:      '{count} file | {count} files',
    footer:     '{files} · {size}',
  },

  columns: {
    name:    'Name',
    kind:    'Type',
    size:    'Size',
    updated: 'Changed',
  },

  view: {
    label: 'View',
    list:  'List',
    grid:  'Grid',
  },

  kind: {
    markdown:   'Markdown',
    text:       'Text',
    image:      'Image',
    pdf:        'PDF',
    archive:    'Archive',
    executable: 'Executable',
    binary:     'Binary',
  },

  state: {
    active:   'Active',
    archived: 'Archived',
    trashed:  'In the trash',
  },

  source: {
    upload:    'Uploaded',
    created:   'Created here',
    duplicate: 'Duplicate',
    redacted:  'Redacted copy',
    note:      'Written in Notes',
  },

  browser: {
    kindColumn: 'Kind',
    count:        '{count} file | {count} files',
    empty:        'Empty trash',
    emptyAsk:     'Delete everything in the trash for good?',
    emptyConfirm: 'Empty trash',
    keep:         'Keep',
    uploading:    'Uploading {count} file… | Uploading {count} files…',
    dropHere:     'Drop to upload into {where}',
  },

  bulk: {
    label:    'Selected files',
    selected: '{count} selected | {count} selected',
    moveHint: 'Drag onto a folder to move',
    clear:    'Clear',
  },

  row: {
    select: 'Select {name}',
    rename:          'File name',
    purgeConfirm:    'Delete for good? Its revisions go too.',
    quarantined:     'Quarantined',
    quarantinedHint: 'Looks executable: never opened as text, downloads ask first',
    agent:           'Agent',
    agentHint:       'Last changed by an agent',
    note:            'Note',
    noteHint:        'This Markdown file is a research note',
  },

  open: {
    read:   'Read',
    source: 'Edit source',
    more: 'More actions',
    ask:  'Ask the agent',
  },

  text: {
    lines:      '{count} line | {count} lines',
    truncated:  'too long to edit here; download it to see all of it',
    readOnly:   'read-only',
    wrap:       'Wrap lines',
    noWrap:     'Do not wrap',
    save:       'Save',
    saving:     'Saving…',
    revert:     'Revert',
    saved:      'Saved as revision {revision}',
    conflict:   'Someone else saved this file since you opened it.',
    loadTheirs: 'Load their version',
  },

  hex: {
    label:       'Bytes',
    whole:       'All {size}, shown as bytes.',
    truncated:   'The first {shown} of {size}, shown as bytes. Download the file for the rest.',
    quarantined: 'This file looks executable, so it is only shown as bytes.',
  },

  inspector: {
    close:      'Close details',
    label:      'File details',
    details:    'Details',
    more:       'More',
    type:       'Type',
    size:       'Size',
    folder:     'Folder',
    source:     'Source',
    creator:    'Created by',
    lastWriter: 'Changed by',
    created:    'Created',
    updated:    'Changed',
    id:         'Reference',
    you:        'You',
    agent:      'Agent #{id}',
    checksum:   'SHA-256',
    verify:     'Verify',
    verifying:  'Verifying…',
    intact:     'Matches the stored content',
    mismatch:   'Does not match the stored content',
    revisions:  'Revisions',
    current:    'Current',
    restore:    'Restore',
    restoreAsk: 'Make this the current version?',
    restored:   'Revision {number} restored as a new revision',
  },

  create: {
    label: 'New file',
    hint:  'Enter to create, Esc to cancel. A .md file becomes a research note.',
  },

  empty: {
    title:       'No files here yet',
    hint:        'Upload files or drop them here: evidence, exports, scripts, documents. Anything you send in the chat is kept here too.',
    noMatch:     'No file names match',
    trash:       'The trash is empty',
    archived:    'Nothing is archived',
    noWorkspace:     'Nothing here yet',
    noWorkspaceHint: 'Set up a target first.',
  },

  attached: {
    title:      'Evidence files',
    attach:     'Attach file',
    search:     'Search files to attach',
    none:       'No files attached. Attach a response dump, a screenshot or a script as evidence.',
    noMatch:    'No files match',
    revision:   'revision {number}',
    changed:    'changed since',
    changedHint: 'The file has a newer version than the one pinned as evidence',
    deleted:    'file deleted',
    deletedHint: 'The file was deleted for good; this is what it was',
    renamed:    'now {name}',
    notePlaceholder: 'What this file shows',
    attachedTo: 'Attached to',
    attachTo:   'Attach to…',
    searchObjects: 'Search findings and reports',
    noObjects:  'No findings or reports match',
    nowhere:    'Not attached anywhere yet.',
    report:     'report',
    final:      'final',
    finalHint:  'A final report changes only after it is reopened',
  },

  errors: {
    noWorkspace: 'Phantom is still starting',
  },

  done: {
    uploaded:   '{count} file uploaded | {count} files uploaded',
    created:    '{name} created',
    moved:      '{count} file moved | {count} files moved',
    duplicated: 'Duplicated',
    redacted:   'Saved {name} with credentials masked; the original is unchanged',
    redactedClean: 'Saved {name}; no credentials were found to mask',
    archived:   '{count} file archived | {count} files archived',
    unarchived: '{count} file back from the archive | {count} files back from the archive',
    trashed:    '{count} file moved to the trash | {count} files moved to the trash',
    restored:   '{count} file restored | {count} files restored',
    purged:     '{count} file deleted for good | {count} files deleted for good',
    emptied:    'Trash emptied',
    pinned:     'Pinned',
    unpinned:   'Unpinned',
    copiedId:   'Reference copied',
    copiedHash: 'SHA-256 copied',
    attached:   'Attached to {name}',
    repinned:   'Pinned the current version',
    detached:   'Detached',
  },
}

export type FilesMessages = typeof files

export default files
