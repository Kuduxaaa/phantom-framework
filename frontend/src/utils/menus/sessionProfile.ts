/**
 * The menu of a test account row: check it now (when it has a check
 * request), edit it, open its login recipe, sign in with the recipe
 * (when it has one), delete it (confirmed in the row).
 */

import type { SessionProfile } from '@/api/sessionProfileTypes'
import { t } from '@/i18n'
import { grouped, type MenuItem } from './types'

export type SessionProfileAction = 'check' | 'edit' | 'login' | 'signin' | 'delete'

export function sessionProfileMenu(profile: SessionProfile): MenuItem<SessionProfileAction>[] {
  return grouped<SessionProfileAction>(
    [
      { id: 'check', label: t('workspace.sessions.check'), icon: 'refresh', disabled: !profile.check },
      { id: 'edit', label: t('workspace.sessions.edit'), icon: 'decoder', handoff: true },
    ],
    [
      { id: 'login', label: t('workspace.sessions.login.menu'), icon: 'key', handoff: true },
      { id: 'signin', label: t('workspace.sessions.login.signIn'), icon: 'play', disabled: !profile.has_login },
    ],
    [{ id: 'delete', label: t('workspace.sessions.delete'), icon: 'trash', danger: true, shortcut: 'Del', handoff: true }],
  )
}
