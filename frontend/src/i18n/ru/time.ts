/**
 * Russian: relative times, compact ages, durations and size units.
 */

import type { TimeMessages } from '../en/time'

const time: TimeMessages = {
  justNow: 'только что',
  now:     'сейчас',

  ago: {
    minutes: '{n} мин назад',
    hours:   '{n} ч назад',
    days:    '{n} дн. назад',
  },

  in: {
    minutes: 'через {n} мин',
    hours:   'через {n} ч',
    days:    'через {n} дн.',
  },

  short: {
    seconds: '{n} с',
    minutes: '{n} мин',
    hours:   '{n} ч',
    days:    '{n} д',
    weeks:   '{n} нед',
    months:  '{n} мес',
    years:   '{n} г',
  },

  duration: {
    minutesSeconds: '{m} мин {s} с',
  },

  units: {
    compact: {
      b: '{n} Б',
      k: '{n} КБ',
      m: '{n} МБ',
    },

    size: {
      b:  '{n} Б',
      kb: '{n} КБ',
      mb: '{n} МБ',
      gb: '{n} ГБ',
    },

    binary: {
      b:   '{n} Б',
      kib: '{n} КиБ',
      mib: '{n} МиБ',
      gib: '{n} ГиБ',
    },
  },
}

export default time
