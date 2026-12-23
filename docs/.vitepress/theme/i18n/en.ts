/**
 * The Kuro theme's own strings: home sections, install line, page
 * actions, roadmap overview and the language switch. VitePress's built-in
 * strings (outline, doc footer, search) come from the locale config.
 * English is the source; other languages are typed with this shape.
 */
export interface KuroStrings {
  install: {
    label  : string
    system : string
    copy   : string
    copied : string
    notes  : Record<'windows' | 'unix' | 'docker', string>
  }

  tour : string

  pillars: {
    title      : string
    inProgress : string
  }

  principles: {
    title : string
  }

  pageMd: {
    label  : string
    view   : string
    copy   : string
    copied : string
    failed : string
    llms   : string
  }

  roadmap: {
    eyebrow    : string
    title      : string
    lede       : (total: number, milestones: number) => string
    references : string
    status     : string
    log        : string
    parity     : string
    done       : string
    milestones : string
    building   : string
    showFewer  : string
    showAll    : (count: number) => string
    shipped    : string
    fullLog    : string
    every      : string
    filterBy   : string
    open       : (id: string) => string
    all        : string
    states     : { done: string, progress: string, planned: string }
    ringLabel  : (percent: number) => string
    ringDone   : string
    barLabel   : (done: number, progress: number, planned: number, total: number) => string
    commit     : (hash: string) => string
    note       : string
  }

  lang: {
    label        : string
    untranslated : string
  }
}

export const en: KuroStrings = {
  install: {
    label  : 'Install Phantom',
    system : 'Your system',
    copy   : 'Copy',
    copied : 'Copied',
    notes  : {
      windows : 'In PowerShell. Then type phantom to start it.',
      unix    : 'In a terminal. Then type phantom to start it.',
      docker  : 'In a copy of the repository. Opens on 127.0.0.1:3000.',
    },
  },

  tour: 'How the work goes',

  pillars: {
    title      : 'Everything a test needs, in one place',
    inProgress : 'In progress',
  },

  principles: {
    title : 'What it will not do behind your back',
  },

  pageMd: {
    label  : 'This page for tools and models',
    view   : 'View as Markdown',
    copy   : 'Copy page as Markdown',
    copied : 'Copied',
    failed : 'Copy failed',
    llms   : '/en/llms.txt',
  },

  roadmap: {
    eyebrow    : 'Roadmap',
    title      : 'Building Phantom in the open',
    lede       : (total, milestones) =>
      `${total} tasks across ${milestones} milestones, read from the milestone files when this site is built. Done is a checked task, in progress is an open task with delivered work recorded against it, planned has nothing delivered yet.`,
    references : 'Roadmap references',
    status     : 'Status and limitations',
    log        : 'Verification log',
    parity     : 'Parity matrix',
    done       : 'Definition of done',
    milestones : 'Milestones',
    building   : 'Now building',
    showFewer  : 'Show fewer',
    showAll    : (count) => `Show all ${count}`,
    shipped    : 'Recently shipped',
    fullLog    : 'Full verification log →',
    every      : 'Every task',
    filterBy   : 'Filter tasks by status',
    open       : (id) => `Open ${id} →`,
    all        : 'All',
    states     : { done: 'Done', progress: 'In progress', planned: 'Planned' },
    ringLabel  : (percent) => `${percent}% of roadmap tasks done`,
    ringDone   : 'done',
    barLabel   : (done, progress, planned, total) => `${done} done, ${progress} in progress, ${planned} planned of ${total}`,
    commit     : (hash) => `Commit ${hash} on GitHub`,
    note       : '',
  },

  lang: {
    label        : 'Language',
    untranslated : 'This page is not translated yet; the switch opens the nearest translated page.',
  },
}
