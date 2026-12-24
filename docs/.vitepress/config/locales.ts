import { existsSync, readdirSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'

import type { LocaleConfig } from 'vitepress'

import { ruTheme } from './ru/theme'

/**
 * Where a source page is published: English pages, which live at the
 * root of docs/, under `en/`; Russian pages from docs/ru stay under
 * `ru/`. Every page URL then names its language, so a shared link opens
 * in the language it was copied in. Source files do not move, so paths
 * such as `docs/guides/workspace.md` stay valid across the repository.
 *
 * @param page Source path relative to docs/.
 */
export function publishedPath(page: string): string {
  return page.startsWith('ru/') ? page : `en/${page}`
}

/**
 * English page paths, relative to docs/, that have a Russian counterpart
 * at `ru/<path>`. Read once when the config loads; the theme uses it to
 * send the language switch to the matching page or to the nearest
 * translated parent.
 *
 * @param srcDir Absolute docs/ path.
 */
export function translatedPages(srcDir: string): string[] {
  const root  = join(srcDir, 'ru')
  const pages : string[] = []

  if (!existsSync(root)) {
    return pages
  }

  const walk = (folder: string): void => {
    readdirSync(folder).forEach((name) => {
      const path = join(folder, name)

      if (statSync(path).isDirectory()) {
        walk(path)

        return
      }

      if (name.endsWith('.md')) {
        pages.push(relative(root, path).split('\\').join('/'))
      }
    })
  }

  walk(root)

  return pages.sort()
}

/**
 * VitePress locales: English under `/en/` with the site defaults, Russian
 * under `/ru/` with its own title, description, navigation, sidebar and
 * theme strings. The site root is a small redirect page (redirects.ts).
 *
 * English keeps the `root` key while linking to `/en/`: VitePress decides
 * a page's locale, and the local search index it goes into, from the
 * source path, and the English sources sit at the root of docs/.
 */
export const locales: LocaleConfig = {
  root: {
    label : 'English',
    lang  : 'en-US',
    link  : '/en/',
  },

  ru: {
    label       : 'Русский',
    lang        : 'ru-RU',
    link        : '/ru/',
    title       : 'Phantom',
    description : 'Локальная рабочая станция для исследований безопасности и фреймворк для того, как эти исследования ведутся.',
    themeConfig : ruTheme,
  },
}
