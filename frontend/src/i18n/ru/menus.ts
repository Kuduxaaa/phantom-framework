/**
 * Russian: row menus (`utils/menus/*`).
 */

import type { MenusMessages } from '../en/menus'

const menus: MenusMessages = {
  common: {
    open:          'Открыть',
    rename:        'Переименовать',
    duplicate:     'Дублировать',
    copyLink:      'Копировать ссылку',
    attach:        'Прикрепить к диалогу',
    openInBrowser: 'Открыть в браузере',
    archive:       'В архив',
    restore:       'Восстановить',
    pin:           'Закрепить',
    unpin:         'Открепить',
    delete:        'Удалить…',
    close:         'Закрыть',
    cancel:        'Отменить',
    export:        'Экспорт',
  },

  vault: {
    openActive: 'Открыто (активное пространство)',
    switchTo:   'Переключиться на это пространство',
    domain:     'Копировать домен программы',
    program:    'Открыть страницу программы',
    delete:     'Удалить пространство…',
  },

  conversation: {
    pauseSharing: 'Приостановить передачу контекста',
    shareAgain:   'Снова делиться этим видом',
  },

  target: {
    scan:   'Запустить сканирование…',
    rescan: 'Пересканировать прошлыми движками…',
    copy:   'Копировать идентификатор',
  },

  finding: {
    status:   'Статус',
    severity: 'Критичность',
    retest:   'Перепроверить…',
    url:      'Копировать URL',
  },

  enums: {
    new:            'Новая',
    triaging:       'На разборе',
    validated:      'Подтверждена',
    reported:       'Отправлена',
    accepted:       'Принята',
    resolved:       'Исправлена',
    duplicate:      'Дубликат',
    false_positive: 'Ложное срабатывание',
    wont_fix:       'Не будет исправлена',
    reopened:       'Открыта снова',
    suspected:      'Предполагаемая',
    critical:       'Критическая',
    high:           'Высокая',
    medium:         'Средняя',
    low:            'Низкая',
    info:           'Информационная',
    queued:         'В очереди',
    running:        'Выполняется',
    completed:      'Завершено',
    paused:         'Приостановлено',
    failed:         'Ошибка',
    cancelled:      'Отменено',
  },

  payloads: {
    dupSame:      'Рядом с этой',
    dupVault:     'В это пространство',
    dupGlobal:    'В глобальную библиотеку',
    makeCopy:     'Сделать копию',
    hide:         'Скрыть',
    deleteColl:   'Удалить коллекцию…',
    edit:         'Изменить',
    copyValue:    'Копировать значение',
    copyValues:   'Копировать {count} значение | Копировать {count} значения | Копировать {count} значений',
    selectAll:    'Выбрать все',
    trim:         'Обрезать пробелы',
    dropEmpty:    'Убрать пустые значения',
    dedupe:       'Удалить дубликаты',
    delete:       'Удалить',
    deleteMany:   'Удалить {count} полезную нагрузку | Удалить {count} полезные нагрузки | Удалить {count} полезных нагрузок',
    exportLines:  'Текст, по одному в строке',
    exportComma:  'Текст через запятую',
    exportTab:    'Текст через табуляцию',
    exportJson:   'JSON (для повторного импорта)',
    exportCsv:    'CSV с источниками',
  },

  proxy: {
    openSetup:   'Открыть для настройки',
    dupDraft:    'Дублировать как черновик',
    pause:       'Приостановить',
    resume:      'Возобновить',
    allHosts:    'Показать все хосты',
    onlyHost:    'Показать только этот хост',
    scanHost:    'Сканировать {host}…',
    unscope:     'Убрать из скоупа',
    scope:       'Добавить в скоуп',
    exclude:     'Исключить из скоупа',
    copyHost:    'Копировать хост',
    reopen:      'Вернуть закрытую вкладку',
    pinTop:      'Закрепить сверху',
    editNote:    'Изменить заметку…',
    newFinding:  'Создать находку по этому сравнению…',
    pinTraffic:  'Закрепить в разделе «Трафик»',
  },

  program: {
    refresh:  'Обновить скоуп',
    watch:    'Следить',
    unwatch:  'Не следить',
    vault:    'Открыть его пространство',
    provider: 'Открыть на платформе',
    copy:     'Копировать ссылку на программу',
    review:   'Посмотреть изменение',
    seen:     'Отметить просмотренным',
    openReport: 'Открыть на платформе',
    reportActivity: 'Показать историю',
    copyReport: 'Копировать ссылку на отчёт',
  },

  bountyAccount: {
    runs: 'Журнал синхронизаций…',
    sync:   'Синхронизировать программы',
    reports: 'Синхронизировать мои отчёты',
    check:  'Проверить доступ',
    token:  'Заменить токен…',
    remove: 'Удалить аккаунт…',
  },

  linkedRequest: {
    preview: 'Показать здесь',
    caption: 'Изменить подпись',
    copy:   'Копировать URL',
    unlink: 'Отвязать от находки',
  },

  duplicate: {
    keep:  'Оставить эту',
    merge: 'Объединить с оставленной',
  },

  revision: {
    view:    'Открыть',
    restore: 'Восстановить эту версию',
    copy:    'Копировать текст',
  },

  report: {
    submit:     'Отправить на ревью',
    draft:      'Вернуть в черновик',
    reopen:     'Снова открыть как черновик',
    export:     'Экспорт технической версии',
    exclude:    'Исключить из отчёта',
    include:    'Включить в отчёт',
    refresh:    'Обновить из находки',
    up:         'Переместить выше',
    down:       'Переместить ниже',
    markdown:   'Markdown (.md)',
    html:       'HTML-страница (.html)',
    pdf:        'PDF (через печать)',
    docx:       'Документ Word (.docx)',
  },

  repository: {
    check:   'Проверить обновление',
    discard: 'Отклонить обновление',
    remove:  'Удалить репозиторий',
  },

  schedule: {
    run:    'Запустить сейчас',
    pause:  'Приостановить',
    resume: 'Возобновить',
    delete: 'Удалить расписание',
  },

  scan: {
    pause:  'Приостановить',
    resume: 'Продолжить',
    cancel: 'Отменить сканирование',
    rerun:  'Повторить с теми же настройками',
    again:  'Запустить снова…',
    target: 'Показать цель',
  },

  signature: {
    duplicate: 'Дублировать как свою',
    disable:   'Выключить',
    enable:    'Включить',
    copy:      'Копировать id сигнатуры',
  },

  file: {
    evidence:    'Прикрепить как доказательство…',
    openInNotes: 'Открыть в заметках',
    rename:      'Переименовать',
    pin:         'Закрепить',
    unpin:       'Открепить',
    duplicate:   'Дублировать',
    redact:      'Сохранить копию с маскированием',
    download:    'Скачать',
    copyId:      'Копировать id файла',
    copyHash:    'Копировать SHA-256',
    archive:     'В архив',
    unarchive:   'Вернуть из архива',
    trash:       'В корзину',
    restore:     'Восстановить',
    purge:       'Удалить навсегда',
  },

  attachment: {
    openFinding: 'Открыть находку',
    openReport: 'Открыть отчёт',
    openFile:   'Открыть файл',
    download:   'Скачать закреплённую ревизию',
    repin:      'Закрепить текущую версию',
    note:       'Изменить заметку',
    copyHash:   'Копировать SHA-256',
    detach:     'Открепить',
  },

  skill: {
    customize:   'Настроить (копия в мою библиотеку)',
    copyToVault: 'Копировать в это пространство',
    enable:      'Включить',
    disable:     'Выключить',
    export:      'Экспорт SKILL.md',
    copyId:      'Копировать id навыка',
  },

  tag: {
    history: 'Показать в истории',
    colour:  'Цвет',
  },

  asset: {
    open:    'Открыть',
    accept:  'Принять',
    ignore:  'Игнорировать',
    reset:   'Вернуть в обнаруженные',
    addTarget:  'Добавить как цель…',
    openTarget: 'Открыть его цель',
    history: 'Показать трафик в History',
    copy:    'Копировать значение',
    delete:  'Удалить актив',
  },

  requestCollection: {
    rename: 'Переименовать',
    export: 'Экспорт в JSON',
    delete: 'Удалить коллекцию',
  },

  collectionItem: {
    open:     'Открыть в Repeater',
    rename:   'Переименовать',
    moveUp:   'Выше',
    moveDown: 'Ниже',
    copy:     'Копировать запрос',
    remove:   'Удалить',
  },

  replaceRule: {
    enable:    'Включить',
    disable:   'Выключить',
    duplicate: 'Дублировать',
    moveUp:    'Выше',
    moveDown:  'Ниже',
    remove:    'Удалить',
  },

  oobToken: {
    copy:   'Копировать URL',
    open:   'Показать запросы',
    forget: 'Забыть',
  },

  colours: {
    gray:   'Серый',
    red:    'Красный',
    orange: 'Оранжевый',
    amber:  'Янтарный',
    green:  'Зелёный',
    teal:   'Бирюзовый',
    blue:   'Синий',
    violet: 'Фиолетовый',
    pink:   'Розовый',
  },
}

export default menus
