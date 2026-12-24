import { copyFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

import type { SiteConfig } from 'vitepress'

import { languageKey } from '../theme/i18n/storage'
import { cleanPath } from './pageMeta'

const shell = (title: string, head: string, body: string): string => [
  '<!doctype html>',
  '<html lang="en" class="kuro-redirect">',
  '<head>',
  '<meta charset="utf-8">',
  '<meta name="viewport" content="width=device-width, initial-scale=1">',
  '<meta name="robots" content="noindex">',
  '<meta name="color-scheme" content="dark">',
  `<title>${title}</title>`,
  '<style>html,body{margin:0;background:#000;color:#a3a3a3;font:14px/1.6 ui-sans-serif,system-ui,sans-serif}',
  'body{display:grid;place-items:center;min-height:100vh}a{color:#f0553a;margin:0 8px}',
  '.kuro-redirect.js body{visibility:hidden}</style>',
  head,
  '</head>',
  `<body>${body}</body>`,
  '</html>',
  '',
].join('\n')

/**
 * The site root: sends the reader to `/en/` or `/ru/` by the saved choice,
 * then by the browser's languages, keeping any fragment. The page stays
 * black and hidden while the script decides, so nothing flashes; without
 * scripts, or if the redirect does not happen within a second, it shows
 * plain links to both languages.
 *
 * @param base Site base, for example `/phantom-framework/`.
 */
function rootPage(base: string): string {
  const script = [
    '<script>',
    'document.documentElement.classList.add("js");',
    'setTimeout(function(){document.documentElement.classList.remove("js")},1000);',
    '(function(){var lang;',
    `try{lang=localStorage.getItem(${JSON.stringify(languageKey)})}catch(e){}`,
    'if(lang!=="en"&&lang!=="ru"){var list=navigator.languages||[navigator.language||""];',
    'lang=list.some(function(l){return /^ru\\b/i.test(l)})?"ru":"en"}',
    `location.replace(${JSON.stringify(base)}+lang+"/"+location.hash)})();`,
    '</script>',
  ].join('')

  const links = `<p>Phantom Framework: <a href="${base}en/" hreflang="en">English</a><a href="${base}ru/" hreflang="ru" lang="ru">Русский</a></p>`

  return shell('Phantom Framework', script, links)
}

/**
 * A stub at an address from before the language prefix: replaces itself
 * with the English page at once, keeping the query and the fragment, and
 * falls back to a refresh and a plain link.
 *
 * @param target Absolute path of the page, with the base.
 */
function stubPage(target: string): string {
  const head = [
    `<link rel="canonical" href="${target}">`,
    `<script>location.replace(${JSON.stringify(target)}+location.search+location.hash)</script>`,
    `<meta http-equiv="refresh" content="0; url=${target}">`,
  ].join('\n')

  return shell('Phantom Framework', head, `<p>This page moved to <a href="${target}">${target}</a>.</p>`)
}

/** Pages that moved, by language, from their old address to the new one. */
const MOVED: [string, string][] = [
  ['en/guides/vaults', 'en/guides/workspace'],
  ['ru/guides/vaults', 'ru/guides/workspace'],
  ['en/design/vault-files', 'en/design/workspace-files'],
]

/**
 * Write the root redirect, a stub for every English page at its old
 * unprefixed address (`/guides/workspace` → `/en/guides/workspace`), and a copy
 * of each English Markdown export at its old `.md` address, so links
 * shared before the `/en/` prefix keep working on static hosting.
 *
 * @param siteConfig Resolved site config at build end.
 * @param english    Source paths of the English pages, relative to docs/.
 */
export function writeRedirects(siteConfig: SiteConfig, english: string[]): void {
  const base = siteConfig.site.base
  const out  = siteConfig.outDir

  writeFileSync(join(out, 'index.html'), rootPage(base))

  MOVED.forEach(([from, to]) => {
    mkdirSync(dirname(join(out, `${from}.html`)), { recursive: true })
    writeFileSync(join(out, `${from}.html`), stubPage(`${base}${to}`))
  })

  english.filter((page) => page !== 'index.md').forEach((page) => {
    const clean  = cleanPath(page)
    const file   = clean === '' || clean.endsWith('/') ? `${clean}index.html` : `${clean}.html`
    const target = join(out, file)

    mkdirSync(dirname(target), { recursive: true })
    writeFileSync(target, stubPage(`${base}en/${clean}`))

    const markdown = join(out, 'en', page)

    if (existsSync(markdown)) {
      copyFileSync(markdown, join(out, page))
    }
  })
}
