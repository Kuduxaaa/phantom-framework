/**
 * Slack and Linear (`docs/design/integrations.md`): the two services
 * with their state, the channels or teams Phantom may be asked in, what
 * was asked there, and the Linear issue drafted from a finding. The
 * shapes are the backend's own.
 */

import type { IntegrationRead, IntegrationQuestionRead } from './generated/schema'

export type {
  IntegrationPlace, IntegrationQuestionRead as IntegrationQuestion, IntegrationRead as Integration, IntegrationSetup, IntegrationTest, IntegrationUpdate,
  LinearConnect, LinearIssueCreate, LinearIssueDraft, SlackConnect,
} from './generated/schema'

export type IntegrationKind = IntegrationRead['kind']

export type IntegrationState = IntegrationRead['state']

export type QuestionState = IntegrationQuestionRead['state']

export type IntegrationErrorCode = NonNullable<IntegrationRead['error_code']>
