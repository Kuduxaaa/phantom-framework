/**
 * Russian: the command palette.
 */

import type { PaletteMessages } from '../en/palette'

const palette: PaletteMessages = {
  label:       'Палитра команд',
  placeholder: 'Поиск или команда…',
  input:       'Поиск или команда',
  results:     'Команды',
  empty:       'Нет команд по запросу «{query}»',
  navigate:    'перейти',
  select:      'выбрать',
  count:       'Результатов: {count}',

  groups: {
    navigate: 'Переход',
    actions:  'Действия',
    jump:     'Перейти к',
  },

  go: {
    overview:   'Открыть обзор',
    scope:      'Открыть область (scope)',
    scopeSub:   'Что можно тестировать: хосты, порты и исключения',
    rules:      'Открыть правила',
    rulesSub:   'Лимиты, тестовые аккаунты и работа с данными',
    targets:    'Открыть цели',
    findings:   'Открыть находки',
    recon:      'Открыть разведку',
    team:       'Открыть команду',
    programs:   'Открыть программы',
    browser:    'Открыть браузер',
    scans:      'Открыть сканирования',
    signatures: 'Открыть сигнатуры',
    skills:     'Открыть навыки',
    files:      'Открыть файлы',
    payloads:   'Открыть полезные нагрузки',
    notes:      'Открыть заметки',
    reports:    'Открыть отчёты',
    settings:   'Открыть настройки',
    proxy:      'Открыть прокси',
    decoder:    'Открыть Decoder',
    decoderSub: 'Офлайн-кодирование и разбор JWT',
  },

  actions: {
    newSignature:  'Создать сигнатуру…',
    newTarget:     'Добавить цель…',
    newScan:       'Запустить сканирование…',
    newFinding:    'Записать находку…',
    stopCapture:   'Остановить перехват прокси',
    startCapture:  'Начать перехват прокси',
    detailBeside:  'История: детали запроса справа от таблицы',
    detailBelow:   'История: детали запроса под таблицей',
    historyLayout: 'Раскладка истории прокси',
  },

  jump: {
    target:    'цель · находок: {count}',
    finding:   'находка · {severity}',
    tag:       'Тег: {name}',
    tagSub:    'тег · отмечено: {count}',
    signature: 'сигнатура · v{version}',
    note:        'заметка',
    untitled:    'Заметка без названия',
    requests:    'Запросы с «{query}»',
    requestsSub: 'история прокси',
  },
}

export default palette
