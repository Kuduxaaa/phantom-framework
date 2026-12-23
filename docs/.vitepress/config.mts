import { fileURLToPath } from 'node:url'

import { defineConfig } from 'vitepress'

import { languageClass, shellPrompts } from './config/codeTransformers'
import { head } from './config/head'
import { anchorWarnings, headingAnchors } from './config/headingAnchors'
import { writeLlmsFiles } from './config/llms'
import { locales, publishedPath, translatedPages } from './config/locales'
import { nav } from './config/nav'
import { siteUrl, transformHead, transformPageData, translated } from './config/pageMeta'
import { writeRedirects } from './config/redirects'
import { repoLinks } from './config/repoLinks'
import { roadmapTasks } from './config/roadmapTasks'
import { ruSearch } from './config/ru/theme'
import { kuroCode } from './config/shiki'
import { sidebar } from './config/sidebar'
import { reportLines, translationReport } from './scripts/translations.mjs'

import type { SiteConfig } from 'vitepress'

const base       = '/phantom-framework/'
const repository = 'https://github.com/Kuduxaaa/phantom-framework'
const srcDir     = fileURLToPath(new URL('..', import.meta.url))
const themeDir   = fileURLToPath(new URL('./theme', import.meta.url))
const russian    = translatedPages(srcDir)

russian.forEach((page) => translated.add(page))

/**
 * Build end: the Markdown exports, the root language redirect and the
 * stubs for addresses from before the language prefix, then translation
 * warnings (missing Russian pages, heading mismatches, stale
 * translations). Warnings never fail the build.
 *
 * @param siteConfig Resolved site config.
 */
function buildEnd(siteConfig: SiteConfig): void {
  writeLlmsFiles(siteConfig)
  writeRedirects(siteConfig, siteConfig.pages.filter((page) => !page.startsWith('ru/')))

  const lines = [...new Set([...anchorWarnings, ...reportLines(translationReport(srcDir))])]

  lines.forEach((line) => console.warn(`  translation: ${line}`))
}

/**
 * Phantom documentation site.
 *
 * docs/ is the source root and files are served where they live; the Kuro
 * theme in ./theme is dark only, so the appearance toggle is disabled.
 * Raw HTML in Markdown is off because the existing documents use
 * placeholders such as `<id>` in prose. Links to files that are not
 * pages (sources, folders, files outside docs/) go to GitHub instead,
 * so the dead link check stays strict. The chunk warning limit covers
 * the local search index of each language (about 680 kB English, 715 kB
 * Russian), which loads only when the search dialog opens. For tools and models, every page also ships as Markdown
 * next to its HTML, with llms.txt and llms-full.txt at the root, canonical
 * and Markdown alternate links in each head, and a sitemap.
 *
 * Every page URL names its language: English sources at the root of
 * docs/ are published under /en/ (rewrites, the files do not move), the
 * Russian translation in docs/ru under /ru/, each with its own
 * navigation, sidebar, search strings and llms files. The site root
 * picks a language, and old unprefixed addresses redirect to /en/. Two default theme internals are replaced
 * through aliases: the navbar language menu by Kuro's switch, and
 * `useLangs` by a version that knows which pages are translated.
 */
export default defineConfig({
  lang            : 'en-US',
  title           : 'Phantom',
  titleTemplate   : ':title · Phantom',
  description     : 'A local-first security research workstation, and a framework for how security research is done.',
  base,
  cleanUrls       : true,
  lastUpdated     : true,
  appearance      : 'force-dark',
  srcExclude      : ['**/node_modules/**', 'examples/**'],
  head            : head(base),

  sitemap: {
    hostname: siteUrl,
  },

  transformPageData,
  transformHead,

  locales,
  rewrites : publishedPath,
  buildEnd,

  vite: {
    build: {
      chunkSizeWarningLimit: 800,
    },

    resolve: {
      alias: [
        { find: /^.*\/VPNavBarTranslations\.vue$/, replacement: `${themeDir}/components/KuroLangSwitch.vue` },
        { find: /^\.{1,2}\/composables\/langs$/,    replacement: `${themeDir}/composables/langs.ts` },
      ],
    },
  },

  markdown: {
    html             : false,
    theme            : kuroCode,
    lineNumbers      : false,
    codeTransformers : [languageClass, shellPrompts],
    config           : (md) => {
      headingAnchors(md, srcDir)
      repoLinks(md, { srcDir, repository, branch: 'main', docsPath: 'docs' })
      roadmapTasks(md, repository)
    },
  },

  themeConfig: {
    logo           : { src: '/logo.svg', alt: 'Phantom' },
    siteTitle      : 'Phantom',
    nav,
    sidebar,
    outline        : { level: [2, 3], label: 'On this page' },
    search         : { provider: 'local', options: { locales: { ru: { translations: ruSearch } } } },
    socialLinks    : [{ icon: 'github', link: repository }],
    kuroTranslated : russian,

    editLink: {
      pattern : `${repository}/edit/main/docs/:path`,
      text    : 'Edit this page on GitHub',
    },

    lastUpdated: {
      text          : 'Updated',
      formatOptions : { dateStyle: 'medium' },
    },

    docFooter: {
      prev : 'Previous',
      next : 'Next',
    },

    notFound: {
      title     : 'Page not found',
      quote     : 'There is no page at this address. It may have moved.',
      linkLabel : 'Go to the home page',
      linkText  : 'Home',
    },

    footer: {
      message  : `Released under the <a href="${repository}/blob/main/LICENSE">MIT License</a>.`,
      copyright: 'In umbris vigemus.',
    },
  },
})
