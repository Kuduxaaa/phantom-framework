import type { KuroStrings } from './en'

/**
 * Russian strings of the Kuro theme. Install commands stay as they are.
 */
export const ru: KuroStrings = {
  install: {
    label  : 'Установка Phantom',
    system : 'Ваша система',
    copy   : 'Копировать',
    copied : 'Скопировано',
    notes  : {
      windows : 'В PowerShell. Потом введите phantom, чтобы запустить.',
      unix    : 'В терминале. Потом введите phantom, чтобы запустить.',
      docker  : 'В копии репозитория. Откроется на 127.0.0.1:3000.',
    },
  },

  tour: 'Как идёт работа',

  pillars: {
    title      : 'Всё для проверки в одном месте',
    inProgress : 'В работе',
  },

  principles: {
    title : 'Чего он не сделает у вас за спиной',
  },

  pageMd: {
    label  : 'Эта страница для инструментов и моделей',
    view   : 'Открыть как Markdown',
    copy   : 'Скопировать страницу в Markdown',
    copied : 'Скопировано',
    failed : 'Не удалось скопировать',
    llms   : '/ru/llms.txt',
  },

  roadmap: {
    eyebrow    : 'Дорожная карта',
    title      : 'Phantom строится открыто',
    lede       : (total, milestones) =>
      `Задач: ${total} в ${milestones} этапах. Данные берутся из файлов этапов при сборке сайта. Готово — отмеченная задача, в работе — открытая задача, по которой уже есть сделанная работа, запланировано — по задаче ещё ничего не сделано.`,
    references : 'Материалы дорожной карты',
    status     : 'Статус и ограничения',
    log        : 'Журнал проверок',
    parity     : 'Матрица соответствия',
    done       : 'Критерии готовности',
    milestones : 'Этапы',
    building   : 'Сейчас в работе',
    showFewer  : 'Свернуть',
    showAll    : (count) => `Показать все (${count})`,
    shipped    : 'Недавно выпущено',
    fullLog    : 'Весь журнал проверок →',
    every      : 'Все задачи',
    filterBy   : 'Фильтр задач по статусу',
    open       : (id) => `Открыть ${id} →`,
    all        : 'Все',
    states     : { done: 'Готово', progress: 'В работе', planned: 'Запланировано' },
    ringLabel  : (percent) => `Выполнено ${percent}% задач дорожной карты`,
    ringDone   : 'готово',
    barLabel   : (done, progress, planned, total) => `Из ${total}: готово ${done}, в работе ${progress}, запланировано ${planned}`,
    commit     : (hash) => `Коммит ${hash} на GitHub`,
    note       : 'Названия этапов и тексты задач приводятся на английском, как в файлах дорожной карты; страницы этапов открываются на английском.',
  },

  lang: {
    label        : 'Язык',
    untranslated : 'Эта страница пока только на английском; переключатель откроет ближайшую переведённую страницу.',
  },
}
