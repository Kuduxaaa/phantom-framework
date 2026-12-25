/**
 * Russian: tool activity in plain words. Verbs are nouns of action
 * («Чтение», «Список»), so the object noun takes the genitive: `of` for
 * one («Чтение заметки»), `many` for several («Список заметок»);
 * `target` is the nominative («запрос #812»).
 */

import type { AgentToolsMessages } from '../../en/agent/tools'

const tools: AgentToolsMessages = {
  tools: {
    label:       '{verb} {noun}',
    running:     '{label} · {target}',
    used:        'Использован {count} инструмент | Использовано {count} инструмента | Использовано {count} инструментов',
    earlier:     'Ещё {count} шаг раньше | Ещё {count} шага раньше | Ещё {count} шагов раньше',
    usedFailed:  '{used} · с ошибкой: {count}',
    statusWith:  '{status}: {state}',
    arguments:   'Аргументы',
    copyArgs:    'Копировать аргументы',
    argsCopied:  'Аргументы скопированы',
    result:      'Результат',
    copyResult:  'Копировать результат',
    resultDone:  'Результат скопирован',
    resultState: 'Результат · {state}',
    noDetail:    'Инструмент не вернул подробностей.',

    status: {
      running: 'Выполняется',
      ok:      'Готово',
      failed:  'Ошибка',
      denied:  'Отклонено',
      idle:    'Нет результата',
    },

    activity: {
      toolCall:         'Инструмент',
      toolResult:       'Результат',
      progress:         'Прогресс',
      attachment:       'Вложение',
      approvalResponse: 'Решение',
    },

    duration: {
      ms:  '{n} мс',
      s:   '{n} с',
      min: '{n} мин',
    },

    verbs: {
      read:   'Чтение',
      list:   'Список',
      search: 'Поиск',
      create: 'Создание',
      add:    'Добавление',
      update: 'Обновление',
      set:    'Изменение',
      delete: 'Удаление',
      remove: 'Удаление',
      send:   'Отправка',
      run:    'Запуск',
      start:  'Запуск',
      stop:   'Остановка',
      export: 'Экспорт',
      import: 'Импорт',
    },

    nouns: {
      flow:    { target: 'запрос', of: 'запроса', many: 'запросов' },
      flows:   { target: 'запросы', of: 'запросов', many: 'запросов' },
      workspace:   { target: 'исследование', of: 'исследования', many: 'исследований' },
      note:    { target: 'заметка', of: 'заметки', many: 'заметок' },
      asset:   { target: 'актив', of: 'актива', many: 'активов' },
      finding: { target: 'находка', of: 'находки', many: 'находок' },
      report:  { target: 'отчёт', of: 'отчёта', many: 'отчётов' },
      scan:    { target: 'сканирование', of: 'сканирования', many: 'сканирований' },
      workflow: { target: 'процесс', of: 'процесса', many: 'процессов' },
    },
  },
}

export default tools
