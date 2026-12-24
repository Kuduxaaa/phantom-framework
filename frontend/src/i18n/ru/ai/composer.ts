/**
 * Russian: the AI composer, Bridge clients and form, flow checks.
 */

import type enComposer from '../../en/ai/composer'

const composer: typeof enComposer = {
  sheet: {
    add:              'Добавить подключение',
    addLead:          'Выберите, какой ИИ подключить к Phantom.',
    issuedRotated:    'Новый токен для {name}',
    issuedReady:      'Подключение «{name}» готово',
    issuedLead:       'Скопируйте токен сейчас: он показывается только один раз. Затем выполните шаги.',
    editName:         'Изменить {name}',
    editProvider:     'Стандартный ИИ · изменения применятся к следующему вызову.',
    editToken:        'Bridge · изменения применятся к его следующему запросу и закроют открытые потоки.',
    addPreset:        'Добавить {name}',
    addStandard:      'Добавить стандартный ИИ',
    presetLead:       'Phantom сам обращается к этой модели. Ничего не отправляется, пока вы не начнёте диалог и не подтвердите, чем он делится.',
    standardLead:     'Выберите провайдера модели. Облачным провайдерам нужен API-ключ; локальные работают на этой машине или в вашей сети.',
    connectClient:    'Подключить {name}',
    addBridge:        'Добавить подключение Bridge',
    clientLead:       'Назовите его, выберите, что ему разрешено, затем скопируйте токен и выполните показанные шаги.',
    bridgeLead:       'Агент, запущенный в другом месте, подключается к Phantom по собственному токену.',
    added:            'Добавлено: {name}. Выберите его на странице агента',
    saved:            'Сохранено: {name}',
  },

  footer: {
    copied:           'Готово, токен скопирован',
    saveChanges:      'Сохранить изменения',
    addProvider:      'Добавить провайдера',
    createToken:      'Создать токен',
  },

  clients: {
    title:            'Какой агент подключается?',
    hint:             'Каждое подключение Bridge получает собственный токен и делает только то, что разрешают его права.',
    claudeCode: {
      line:           'Живой канал: то, что вы пишете на странице агента, приходит в запущенную сессию Claude Code, и он отвечает там, используя все инструменты Phantom.',
      placeholder:    'Claude Code на моём ноутбуке',
    },
    codex: {
      line:           'Codex вызывает инструменты Phantom по MCP с токеном, который настраивается в его config.toml.',
      placeholder:    'Codex на моём ноутбуке',
    },
    mcp: {
      title:          'Другой MCP-клиент',
      line:           'Cursor, Claude Desktop или любой клиент, поддерживающий MCP через HTTP или stdio, вызывает инструменты Phantom с токеном.',
      name:           'MCP-клиент',
      placeholder:    'Мой MCP-клиент',
    },
    custom: {
      title:          'Свой клиент Bridge',
      line:           'Ваш собственный агент работает с Agent Bridge API (диалоги, задачи, подтверждения) по токену. Протокол Bridge описан в документации.',
      name:           'Клиент Bridge',
      placeholder:    'Мой исследовательский агент',
    },
  },

  bridgeForm: {
    name:             'Название',
    nameHint:         'Показывается в выборе агента и в журнале активности.',
    placeholder:      'Мой агент',
    note:             'Заметка',
    noteHint:         'Необязательно: где и зачем используется.',
    notePlaceholder:  'Помощник по разведке',
    permissions:      'Права',
    permissionsHint:  'Phantom проверяет их перед каждым вызовом инструмента. Полный доступ — это всё, что может разрешить право; правила на вкладке «Доступ» остаются запретами при любом выборе.',
    expiry:           'Срок действия',
    expiryNow:        '{text}.',
    changeExpiry:     'Изменить срок действия',
    expiresAfter:     'Истекает через',
    expiryDate:       'Дата истечения',
  },

  flow: {
    tokenFailed:      'Не удалось сохранить подключение',
    providerFailed:   'Не удалось сохранить провайдера',
    chooseProvider:   'Выберите провайдера',
    nameRequired:     'Назовите подключение, чтобы потом его узнать',
    futureExpiry:     'Выберите дату истечения в будущем',
    modelsFound:      'Найдена {count} модель ({ms} мс) | Найдено {count} модели ({ms} мс) | Найдено {count} моделей ({ms} мс)',
    modelsFailed:     'Не удалось получить список моделей',
  },
}

export default composer
