/**
 * Russian: the grant matrix, the permission presets and the access summary.
 */

import type { ConnectionsMessages } from '../../en/connections'

const grants: ConnectionsMessages['grants'] = {
  matrixLabel:   'Разрешения по ресурсам и действиям',
  resource:      'Ресурс',
  destructive:   'Разрушающее действие: выдавайте осторожно',
  destructiveSr: '(разрушающее)',
  notApplicable: 'Неприменимо',
  cell:          '{resource}: {action}',

  actions: {
    read:    'чтение',
    create:  'создание',
    update:  'изменение',
    delete:  'удаление',
    export:  'экспорт',
    execute: 'запуск',
  },

  short: {
    read:    'чт.',
    create:  'созд.',
    update:  'изм.',
    delete:  'удал.',
    export:  'эксп.',
    execute: 'зап.',
  },

  resources: {
    engagement:      { label: 'Проект',               hint: 'Цели, скоуп и правила тестирования; сканирования' },
    http_evidence:   { label: 'HTTP-данные',          hint: 'История прокси, тела, кадры WebSocket, HAR; удаление очищает и подрезает историю' },
    notes:           { label: 'Заметки',              hint: 'Исследовательские заметки, папки, ревизии' },
    files:           { label: 'Файлы',                hint: 'Файлы: загрузка, чтение, правка, версии, корзина' },
    skills:          { label: 'Навыки',               hint: 'Исследовательские методики для агентов; создаёте и меняете их только вы' },
    findings:        { label: 'Находки',              hint: 'Находки и их доказательства' },
    payloads:        { label: 'Полезные нагрузки',    hint: 'Библиотека полезных нагрузок' },
    reports:         { label: 'Отчёты',               hint: 'Черновики, комментарии; изменение завершает или переоткрывает, экспорт создаёт файл' },
    workspace:       { label: 'Инструменты',          hint: 'Теги, закладки, представления, вкладки Repeater, сравнения, ассеты' },
    sensitive:       { label: 'Секретные данные',     hint: 'Немаскированные секреты, если это разрешает политика маскирования' },
    testing:         { label: 'Активное тестирование', hint: 'Повтор запросов, отправка из Repeater, перехват, сканирования, Intruder' },
    bridge:          { label: 'Agent Bridge',         hint: 'Диалоги, сообщения, задачи; запуск — управление интерфейсом (открыть, подсветить, перейти)' },
  },

  cells: {
    bridgeExecute:      'Управлять интерфейсом (открыть, подсветить, перейти)',
    engagementCreate:    'Добавлять цели',
    engagementUpdate:    'Изменять скоуп и цели',
    engagementDelete:    'Удалять цели',
    httpEvidenceDelete: 'Удалять, очищать и подрезать историю',
    reportsUpdate:      'Писать отчёты, завершать и переоткрывать их',
    reportsExport:      'Экспортировать отчёты',
  },

  presets: {
    label:     'Пресет',
    custom:    'Свой набор',
    customOn:  'Настроено вручную в матрице ниже.',

    read_only: {
      label:       'Только чтение',
      description: 'Читает исследовательские данные; ничего не меняет.',
    },

    research_assistant: {
      label:       'Исследовательский ассистент',
      description: 'Читает, пишет заметки, файлы, находки, полезные нагрузки, теги, закладки и представления, управляет интерфейсом. Без тестирования и удаления.',
    },

    testing_partner: {
      label:       'Напарник по тестированию',
      description: 'Исследовательский ассистент, который ещё готовит отчёты и тестирует в скоупе: Repeater, Intruder и сканирования. Без открытых секретов, изменения скоупа и удаления.',
    },

    report_drafting: {
      label:       'Подготовка отчётов',
      description: 'Читает, готовит черновики отчётов и заметок, сортирует находки. Без тестирования и удаления.',
    },

    full_access: {
      label:       'Полный доступ',
      description: 'Всё: активное тестирование, немаскированные секреты, изменение скоупа, удаление истории, завершение и экспорт отчётов.',
    },
  },

  summary: {
    noAccess:      'Нет доступа',
    custom:        'Свой набор · {count} разрешение | Свой набор · {count} разрешения | Свой набор · {count} разрешений',
    customNotable: 'Свой набор · {count} разрешение · {notable} | Свой набор · {count} разрешения · {notable} | Свой набор · {count} разрешений · {notable}',
    testing:       'тестирование',
    secrets:       'секреты',
    deletes:       'удаление',
  },
}

export default grants
