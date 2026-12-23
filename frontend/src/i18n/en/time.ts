/**
 * English: relative times, compact ages, durations and size units. The
 * formatting helpers in `i18n/format.ts` fill the numbers in, already
 * formatted for the language.
 */

const time = {
  justNow: 'just now',
  now:     'now',

  ago: {
    minutes: '{n}m ago',
    hours:   '{n}h ago',
    days:    '{n}d ago',
  },

  in: {
    minutes: 'in {n}m',
    hours:   'in {n}h',
    days:    'in {n}d',
  },

  short: {
    seconds: '{n}s',
    minutes: '{n}m',
    hours:   '{n}h',
    days:    '{n}d',
    weeks:   '{n}w',
    months:  '{n}mo',
    years:   '{n}y',
  },

  duration: {
    minutesSeconds: '{m}m {s}s',
  },

  units: {
    compact: {
      b: '{n}B',
      k: '{n}K',
      m: '{n}M',
    },

    size: {
      b:  '{n} B',
      kb: '{n} KB',
      mb: '{n} MB',
      gb: '{n} GB',
    },

    binary: {
      b:   '{n} B',
      kib: '{n} KiB',
      mib: '{n} MiB',
      gib: '{n} GiB',
    },
  },
}

export type TimeMessages = typeof time

export default time
