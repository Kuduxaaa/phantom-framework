/**
 * Russian: the Skills page («Навыки»).
 */

import type { SkillsMessages } from '../en/skills'

const skills: SkillsMessages = {
  title: 'Навыки',

  side: {
    new:     'Новый навык',
    import:  'Импорт SKILL.md',
    search:  'Название, id или описание…',
    none:    'Навыков пока нет.',
    noMatch: 'Ничего не найдено.',
    off:     'Выкл.',
  },

  filter: {
    all:     'Все',
    builtin: 'Встроенные',
    global:  'Мои',
    vault:   'Только здесь',
  },

  scope: {
    builtin: 'Встроенный · только чтение',
    global:  'Ваша библиотека',
    vault:   'Это пространство',
  },

  scopeWord: {
    builtin: 'встроенный',
    global:  'библиотечный',
    vault:   'навык пространства',
  },

  hero: {
    by:           'автор: {author}',
    overrides:    'Заменяет навык с тем же id ({scopes})',
    on:           'Вкл.',
    off:          'Выкл.',
    toggle:       'Навык включён',
    inVault:      'в этом пространстве',
    offInLibrary: 'Выключен в вашей библиотеке',
    customize:    'Настроить',
    copyToVault:  'Копия в пространстве',
    export:       'Экспорт',
    delete:       'Удалить',
    confirm:      'Удалить навык со всеми версиями? В разговорах останется то, что они уже использовали.',
    keep:         'Оставить',
    confirmYes:   'Удалить навык',
  },

  figures: {
    checks:   'Проверки',
    sections: 'Разделы',
    versions: 'Версии',
    grants:   'Права',
  },

  tabs: {
    overview: 'Обзор',
    source:   'SKILL.md',
    versions: 'Версии',
  },

  overview: {
    checklist:  'Чек-лист',
    sections:   'Разделы',
    tokens:     '~{count} токен | ~{count} токена | ~{count} токенов',
    flags:      'Подозрительные инструкции',
    flagsHint:  'Сканер нашёл текст, который пытается изменить правила агента. Прочитайте его, прежде чем включать навык.',
    flagAt:     'строка {line} · {location}',
    warnings:   'Предупреждения',
  },

  facts: {
    appliesTo:    'Применяется к',
    modules:      'Модули',
    objects:      'Объекты',
    technologies: 'Технологии',
    anyState:     'любой статус',
    everywhere:   'Предлагается везде',
    needs:        'Ожидаемые права',
    needsHint:    'Что нужно агенту, чтобы следовать навыку. Сам навык прав не даёт.',
    worksWith:    'Работает с',
    unknown:      'неизвестная возможность',
    dependsOn:    'Зависит от',
    references:   'Ссылки',
    hidden:       'здесь не видно',
    notFound:     'не найдено',
    config:       'Настройки',
    defaultValue: 'по умолчанию {value}',
    provenance:   'Происхождение',
    author:       'Автор',
    origin:       'Источник',
    license:      'Лицензия',
    attribution:  'Атрибуция',
    source:       'Оригинал',
    changes:      'Изменения',
  },

  dependency: {
    ok:       'есть',
    missing:  'нет',
    conflict: 'нет подходящей версии',
    disabled: 'выключен',
  },

  origin: {
    builtin: 'Встроенный',
    user:    'Вы',
    agent:   'Агент',
    import:  'Импорт',
  },

  source: {
    readOnly:   'Встроенные навыки доступны только для чтения. Нажмите «Настроить», чтобы сделать свою версию.',
    saved:      'Сохранено',
    unsaved:    'Есть несохранённые изменения',
    revert:     'Отменить',
    save:       'Сохранить',
    saving:     'Сохранение…',
    checking:   'Проверка…',
    valid:      'Без ошибок',
    problems:   '{count} ошибка | {count} ошибки | {count} ошибок',
    warnings:   '{count} предупреждение | {count} предупреждения | {count} предупреждений',
  },

  create: {
    title:    'Новый навык',
    hint:     'Опишите навык в формате SKILL.md: сначала YAML-заголовок, затем методика в Markdown. Текст проверяется по ходу ввода.',
    where:    'Сохранить в',
    global:   'Мою библиотеку',
    vault:    'Это пространство',
    submit:   'Создать навык',
    creating: 'Создание…',
    cancel:   'Отмена',
  },

  versions: {
    current:      'Текущая',
    restoredFrom: 'восстановлена из {number}',
    by:           'автор: {actor}',
    flagged:      'отмечено: {count}',
    compare:      'Изменения от версии {from} до {to}',
    changed:      'Изменено: {fields}',
    noChanges:    'Текст не изменился.',
    pick:         'Выберите более старую версию, чтобы увидеть, что изменилось с тех пор.',
    restore:      'Восстановить эту версию',
    restoring:    'Восстановление…',
    single:       'Пока есть только версия {version}, от',
  },

  empty: {
    title: 'Навыков пока нет',
    hint:  'Навык хранит методику исследования: инструкции, чек-лист и контекст, к которому он относится. Напишите свой или импортируйте SKILL.md.',
  },

  done: {
    saved:     '{name}: сохранена версия {version}',
    unchanged: 'Ничего не изменилось, новая версия не создана',
    created:   'Навык «{name}» создан',
    imported:  'Навык «{name}» импортирован',
    deleted:   'Навык «{name}» удалён',
    copied:    'Копия «{name}» готова, её можно править',
    enabled:   '«{name}» включён',
    disabled:  '«{name}» выключен',
    restored:  '{name}: восстановлено как {version}',
    idCopied:  'Id навыка скопирован',
    exists:    'Навык с таким id уже есть. Откройте его и вставьте новый текст в SKILL.md, чтобы сохранить его как версию.',
  },
}

export default skills
