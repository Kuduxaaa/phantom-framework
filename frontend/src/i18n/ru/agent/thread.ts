/**
 * Russian: the conversation thread.
 */

import type { AgentThreadMessages } from '../../en/agent/thread'

const thread: AgentThreadMessages = {
  thread: {
    label: 'Диалог',
  },

  turn: {
    you:        'Вы, {time}',
    retry:      'Повторить',
    agentError: 'Агент сообщил об ошибке.',
    again:      'Попробовать ещё раз',
    againText:  'Попробуй ещё раз.',
    edit:       'Изменить сообщение',
    editLabel:  'Изменить сообщение',
    editNote:   'После сохранения всё, что было после этого сообщения, удаляется, и на него отвечают заново.',
    editCancel: 'Отмена',
    editSave:   'Сохранить и отправить',
    writing:    'Пишет',
    gap:        'Часть ответа потерялась; полный текст появится, когда ответ завершится.',
  },

  evidence: {
    label:    'Проверка доказательств',
    checking: 'Проверка ссылок…',
    found:    'Ссылок найдено: {count}',
    missing:  'Ссылок не найдено: {count}; считайте их непроверенными',
    failed:   'Не удалось проверить ссылки',
  },

  pending: {
    label:   'Ваше сообщение, ещё не сохранено',
    sending: 'Отправка…',
    notSent: 'Не отправлено · {error}',
    retry:   'Повторить',
    discard: 'Удалить',
  },

  delivery: {
    waiting:    'Отправлено · ждёт, пока агент заберёт',
    next:       'Отправлено · прочтёт после текущего шага',
    queued:     'В очереди · уйдёт, когда агент подключится',
    failedWith: 'Не доставлено · {reason}',
    failed:     'Не доставлено',
  },

  reply: {
    actions:    'Действия с ответом',
    copied:     'Скопировано',
    copyMd:     'Копировать как Markdown',
    copyReply:  'Копировать ответ как Markdown',
    quote:      'Процитировать в поле ввода',
    quoteReply: 'Процитировать ответ в поле ввода',
  },

  reasoning: {
    thinking:   'Размышляет',
    thoughtFor: 'Размышлял {time}',
    thought:    'Размышления',
  },

  approval: {
    aria:           'Запрос на одобрение: {title}',
    needed:         'Нужно одобрение',
    request:        'Запрос на одобрение',
    changes:        'Что изменится',
    touches:        'Затрагивает',
    scope:          'Скоуп',
    grant:          'Право',
    note:           'Примечание',
    approve:        'Одобрить',
    deny:           'Отклонить',
    stop:           'Остановить агента',
    stopHint:       'Отклонить и завершить его работу',
    details:        'Подробнее',
    less:           'Свернуть',
    always:         'Всегда разрешать это',
    alwaysHint:     'Одобрить и больше не спрашивать про «{title}» в этом разговоре. Остальные инструменты по-прежнему спрашивают.',
    expiring:       'истекает',
    expiresSeconds: 'истекает через {n} с',
    expiresMinutes: 'истекает через {n} мин',
    expiresHours:   'истекает через {n} ч',
    grantLine:      '{resource} · {action}',

    states: {
      pending:  'Ждёт вашего решения',
      approved: 'Одобрено',
      denied:   'Отклонено',
      expired:  'Истекло',
    },

    actions: {
      read:    'чтение',
      create:  'создание',
      update:  'изменение',
      delete:  'удаление',
      export:  'экспорт',
      execute: 'запуск',
    },
  },

  task: {
    plan:   'План',
    step:   { pending: 'предстоит', running: 'выполняется', done: 'сделано', skipped: 'пропущено', failed: 'не удалось' },
    aria:        'Задача {action}: {line}',
    resume:      'Продолжить',
    resumeLabel: 'Продолжить задачу',
    pause:       'Пауза',
    pauseLabel:  'Приостановить задачу',
    cancel:      'Отменить',
    cancelLabel: 'Отменить задачу',

    states: {
      queued:           'В очереди',
      delivered:        'Принята',
      running:          'Выполняется',
      awaitingApproval: 'Ждёт одобрения',
      paused:           'Приостановлена',
      completed:        'Готово',
      failed:           'Ошибка',
      cancelled:        'Отменена',
      expired:          'Истекла',
    },
  },

  working: {
    label: 'Работает',
    slow:  'Ответа всё ещё нет. Если {name} запущен в терминале, возможно, он ждёт там, пока вы разрешите инструмент, например phantom_reply.',
  },
}

export default thread
