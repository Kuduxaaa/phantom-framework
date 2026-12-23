import type { DefaultTheme } from 'vitepress'

import { ruNav } from './nav'
import { ruSidebar } from './sidebar'

const repository = 'https://github.com/Kuduxaaa/phantom-framework'

/**
 * Russian theme strings: navigation, sidebar, outline, doc footer, edit
 * link, last updated, the 404 page and the small labels the default
 * theme reads for screen readers and the mobile menu.
 */
export const ruTheme: DefaultTheme.Config = {
  nav     : ruNav,
  sidebar : ruSidebar,
  outline : { level: [2, 3], label: 'На этой странице' },

  editLink: {
    pattern : `${repository}/edit/main/docs/:path`,
    text    : 'Изменить эту страницу на GitHub',
  },

  lastUpdated: {
    text          : 'Обновлено',
    formatOptions : { dateStyle: 'medium' },
  },

  docFooter: {
    prev : 'Назад',
    next : 'Далее',
  },

  notFound: {
    code      : '404',
    title     : 'Страница не найдена',
    quote     : 'Такой страницы нет. Возможно, её переместили или она ещё не переведена.',
    linkLabel : 'На главную',
    linkText  : 'На главную',
  },

  footer: {
    message  : `Распространяется по <a href="${repository}/blob/main/LICENSE">лицензии MIT</a>.`,
    copyright: 'In umbris vigemus.',
  },

  langMenuLabel      : 'Язык',
  returnToTopLabel   : 'Наверх',
  sidebarMenuLabel   : 'Меню',
  skipToContentLabel : 'Перейти к содержимому',
}

/**
 * Russian strings for the local search button and dialog.
 */
export const ruSearch: DefaultTheme.LocalSearchOptions['translations'] = {
  button: {
    buttonText      : 'Поиск',
    buttonAriaLabel : 'Поиск по документации',
  },

  modal: {
    displayDetails   : 'Показать подробности',
    resetButtonTitle : 'Очистить запрос',
    backButtonTitle  : 'Закрыть поиск',
    noResultsText    : 'Ничего не найдено по запросу',

    footer: {
      selectText               : 'открыть',
      selectKeyAriaLabel       : 'Enter',
      navigateText             : 'перейти',
      navigateUpKeyAriaLabel   : 'стрелка вверх',
      navigateDownKeyAriaLabel : 'стрелка вниз',
      closeText                : 'закрыть',
      closeKeyAriaLabel        : 'Escape',
    },
  },
}
