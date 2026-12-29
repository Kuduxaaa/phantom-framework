import { createApp } from 'vue'
import { createPinia } from 'pinia'

import '@/styles/fonts.css'
import '@/styles/tokens.css'
import '@/styles/tokens-dark.css'
import '@/styles/tokens-dark-code.css'
import '@/styles/tokens-light.css'
import '@/styles/tokens-light-code.css'
import '@/styles/app.css'
import '@/styles/syntax.css'
import '@/styles/base.css'
import '@/styles/utilities.css'
import '@/styles/menus.css'
import '@/styles/page.css'
import '@/styles/facts.css'
import '@/styles/start.css'
import '@/styles/rows.css'
import '@/styles/groups.css'

import App from './App.vue'
import { i18n } from './i18n'
import router from './router'
import { accessSession } from '@/api/access'
import PAccessSignIn from '@/components/access/PAccessSignIn.vue'
import { startTheme } from '@/composables/useTheme'
import { flushOnLeave } from '@/utils/uiControl/unsaved'

startTheme()
flushOnLeave()

/**
 * Mount Phantom, or the sign-in screen when this workstation has an
 * access token and the browser has no session yet.
 */
async function boot(): Promise<void> {
  const session = await accessSession()

  if (session.required && !session.signed_in) {
    createApp(PAccessSignIn).mount('#app')

    return
  }

  const app = createApp(App)

  app.use(createPinia())
  app.use(i18n)
  app.use(router)

  await router.isReady().catch(() => undefined)
  app.mount('#app')

  if (import.meta.env.DEV) {
    const { sweep } = await import('@/utils/a11ySweep')
    const { useUiStore } = await import('@/stores/ui')

    Object.assign(window, { phantomA11ySweep: () => sweep(router, useUiStore()) })
  }
}

void boot()
