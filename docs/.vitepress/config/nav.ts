import type { DefaultTheme } from 'vitepress'

/**
 * Top navigation: the introduction, the guides that follow a research
 * session, agents, the reference, the roadmap and how to support Phantom.
 */
export const nav: DefaultTheme.NavItem[] = [
  { text: 'Introduction', link: '/en/getting-started',   activeMatch: '^/en/(getting-started|why-phantom|concepts|architecture|README)' },
  { text: 'Guides',       link: '/en/guides/workspace',     activeMatch: '^/en/guides/' },
  { text: 'Agents',       link: '/en/agents/mcp',        activeMatch: '^/en/agents/' },
  { text: 'Reference',    link: '/en/reference/models/', activeMatch: '^/en/(reference|files|design)/' },
  { text: 'Roadmap',      link: '/en/roadmap/',          activeMatch: '^/en/roadmap/' },
  { text: 'Support',      link: '/en/support',           activeMatch: '^/en/support' },
]
