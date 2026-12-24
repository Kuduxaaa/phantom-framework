import type { DefaultTheme } from 'vitepress'

/**
 * Russian top navigation, the English one under `/ru/`. The roadmap
 * overview is translated; the pages behind it open in English.
 */
export const ruNav: DefaultTheme.NavItem[] = [
  { text: 'Введение',       link: '/ru/getting-started',   activeMatch: '^/ru/(getting-started|why-phantom|concepts|architecture|README)' },
  { text: 'Руководства',    link: '/ru/guides/workspace',     activeMatch: '^/ru/guides/' },
  { text: 'Агенты',         link: '/ru/agents/mcp',        activeMatch: '^/ru/agents/' },
  { text: 'Справочник',     link: '/ru/reference/models/', activeMatch: '^/ru/(reference|files|skills)/' },
  { text: 'Дорожная карта', link: '/ru/roadmap/',          activeMatch: '^/ru/roadmap/' },
  { text: 'Поддержка',      link: '/ru/support',           activeMatch: '^/ru/support' },
]
