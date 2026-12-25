/**
 * Russian: the composer and what it attaches.
 */

import type { AgentComposerMessages } from '../../en/agent/composer'

const composer: AgentComposerMessages = {
  composer: {
    placeholder:    'Сообщение для {name}',
    placeholderAny: 'Сообщение агенту',
    placeholderRun: 'Уточните задачу или Esc, чтобы остановить',
    attached:       'Вложения',
    add:            'Добавить файлы или упоминание',
    upload:         'Загрузить файлы',
    mention:        'Упомянуть объект',
    uploading:      'Загрузка: {name}…',
    stopTitle:      'Остановить текущую задачу (Escape)',
    stop:           'Стоп',
    sendTitle:      'Отправить (Enter) · новая строка (Shift+Enter)',
    send:           'Отправить',
    editorLabel:    'Сообщение агенту',
    theAgent:       'агент',
  },

  mode: {
    title:       'Одобрения',
    stopBypass:  'Снова спрашивать перед изменениями',
    aria:        'Одобрения: {mode}',
    ask:         'Нужны',
    askHint:     'Всё, кроме чтения, ждёт вашего одобрения.',
    standing:    'Кроме {count} вида вызовов, разрешённого этой модели в настройках. | Кроме {count} видов вызовов, разрешённых этой модели в настройках. | Кроме {count} видов вызовов, разрешённых этой модели в настройках.',
    allowed:     'Здесь не спрашивает: {tools}. Выберите этот пункт, чтобы снова спрашивать.',
    allowedChip: 'Всегда: {tools}',
    askAgain:    'Снова спрашивать про них',
    bypass:      'Отключены',
    bypassClick: 'Нажмите, чтобы снова спрашивал.',
    bypassHint:  'Агент использует все выданные права, включая сканирования и атаки. Скоуп и лимиты действуют.',
  },

  picker: {
    choose:       'Выберите агента',
    none:         'Нет агента',
    talkTo:       'Собеседник',
  },

  skills: {
    button:    'Навыки',
    aria:      'Выбрать навыки для сообщения',
    suggested: 'Подходят к этому экрану',
    all:       'Включённые навыки',
    none:      'Нет включённых навыков.',
    loading:   'Загрузка навыков…',
    manage:    'Управление навыками…',
  },

  skillsUsed: {
    count:   '{count} навык | {count} навыка | {count} навыков',
    aria:    'Навыки, которые агент загрузил в этом разговоре: {count}',
    title:   'Загружено в этом разговоре',
    core:    'метод',
    section: 'раздел {name}',
    meta:    'описание',
    tokens:  '{count} токен | {count} токена | {count} токенов',
  },

  model: {
    select:       'Выберите модель',
    aria:         'Модель: {name}',
    choose:       'Выберите модель',
    listing:      'Загружаем список моделей…',
    none:         'Модели не найдены',
    couldNotList: 'Не удалось получить список моделей',
    search:       'Поиск модели',
    noMatch:      'Нет подходящих моделей',
    context:      'контекст {size}',
    refresh:      'Обновить список',
    local:        'Работает на этой машине',
    remote:       'Работает на удалённом сервере',
  },

  refs: {
    number:   '{kind} #{id}',
    open:     'Открыть: {what}',
    openWith: 'Открыть: {what} — {description}',
    remove:   'Убрать: {what}',
  },

  kinds: {
    flow:              'Запрос',
    finding:           'Находка',
    target:            'Цель',
    note:              'Заметка',
    scan:              'Сканирование',
    payloadCollection: 'Полезные нагрузки',
    attack:            'Атака',
    repeater:          'Repeater',
    repeaterTab:       'Вкладка Repeater',
    comparison:        'Сравнение',
    asset:             'Актив',
    report:            'Отчёт',
    reportSection:     'Раздел',
    file:              'Файл',
    wsSession:         'WebSocket',
    wsFrame:           'Фрейм',
    task:              'Задача',
    workspace:         'Исследование',
    skill:             'Навык',
  },

  pages: {
    history:       'История',
    intercept:     'Intercept',
    repeater:      'Repeater',
    intruder:      'Intruder',
    comparer:      'Comparer',
    decoder:       'Decoder',
    websockets:    'WebSockets',
    timeline:      'Таймлайн',
    proxySettings: 'Настройки прокси',
    rules:         'Правила замены',
    workspace:     'Обзор',
    targets:       'Цели',
    findings:      'Находки',
    assets:        'Активы',
    skills:        'Навыки',
    files:         'Файлы',
    workflows:     'Сценарии',
    scans:         'Сканирования',
    signatures:    'Сигнатуры',
    payloads:      'Полезные нагрузки',
    notes:         'Заметки',
    reports:       'Отчёты',
    settings:      'Настройки',
    agent:         'Агент',
    tags:          'Тег',
  },

  context: {
    open:        '{kind} #{id}',
    selected:    'выбрано: {count}',
    characters:  'выделен {count} символ | выделено {count} символа | выделено {count} символов',
    filter:      'фильтр {key}={value}',
    moreFilters: 'ещё {count} фильтр | ещё {count} фильтра | ещё {count} фильтров',
    rows:        '{count} строка | {count} строки | {count} строк',
  },
}

export default composer
