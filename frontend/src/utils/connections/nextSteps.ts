/**
 * What needs the user on the Connections tab, most urgent first: calls
 * waiting for an approval, then every enabled provider whose last test
 * failed. Pure, so the order and wording are tested; the wording follows
 * the interface language.
 */

import type { Provider } from '@/api/providerTypes'
import { t, tn } from '@/i18n'

export interface AttentionStep {
  key:       string
  title:     string
  text:      string
  label:     string
  targetId?: number
}

/**
 * What needs attention now.
 */
export function attentionSteps(providers: Provider[], approvals: number): AttentionStep[] {
  const failing = providers.filter((item) => item.enabled && item.last_test.ok === false).map((provider) => ({
    key:      `test:${provider.id}`,
    title:    t('connections.overview.steps.testFailed', { name: provider.display_name }),
    text:     provider.last_test.message ?? t('connections.overview.steps.testFailedText'),
    label:    t('connections.overview.steps.testAgain'),
    targetId: provider.id,
  }))

  if (!approvals) {
    return failing
  }

  return [{
    key:   'approvals',
    title: tn('connections.overview.steps.approvals', approvals),
    text:  t('connections.overview.steps.approvalsText'),
    label: t('connections.overview.steps.review'),
  }, ...failing]
}
