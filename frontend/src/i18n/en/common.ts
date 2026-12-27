/**
 * English: words shared by every area. Actions on buttons and menus,
 * states, and the generic messages of toasts and empty views. An area
 * keeps its own wording in its own module; only text that means the
 * same everywhere belongs here.
 */

const common = {
  actions: {
    add:       'Add',
    apply:     'Apply',
    archive:   'Archive',
    back:      'Back',
    cancel:    'Cancel',
    clear:     'Clear',
    close:     'Close',
    confirm:   'Confirm',
    continue:  'Continue',
    copy:      'Copy',
    create:    'Create',
    delete:    'Delete',
    deleteEll: 'Delete…',
    disable:   'Disable',
    discard:   'Discard',
    dismiss:   'Dismiss',
    done:      'Done',
    edit:      'Edit',
    enable:    'Enable',
    export:    'Export',
    hide:      'Hide',
    import:    'Import',
    keep:      'Keep',
    more:      'More',
    next:      'Next',
    open:      'Open',
    pin:       'Pin',
    remove:    'Remove',
    rename:    'Rename',
    reset:     'Reset',
    restore:   'Restore',
    retry:     'Try again',
    revoke:    'Revoke',
    save:      'Save',
    search:    'Search',
    select:    'Select',
    send:      'Send',
    show:      'Show',
    start:     'Start',
    stop:      'Stop',
    unpin:     'Unpin',
  },

  states: {
    loading:  'Loading…',
    saving:   'Saving…',
    saved:    'Saved',
    deleting: 'Deleting…',
    copied:   'Copied',
    on:       'On',
    off:      'Off',
    none:     'None',
    never:    'Never',
    unknown:  'Unknown',
    planned:  'planned',
  },

  messages: {
    somethingWrong: 'Something went wrong',
    copyFailed:     'Could not copy to the clipboard',
    noMatches:      'No matches',
    noHost:         'On no single host',
  },

  counts: {
    selected: '{count} selected',
    results:  '{count} result | {count} results',
    items:    '{count} item | {count} items',
    more:     'Show {count} more | Show {count} more',
  },

  annotations: {
    bookmark:       'Bookmark',
    removeBookmark: 'Remove bookmark',
    addTag:         'Tag',
    addTagAria:     'Add a tag',
    addNote:        'Note',
    tagged:         '{count} tagged here · everything with this tag',
  },
}

export type CommonMessages = typeof common

export default common
