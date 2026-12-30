/**
 * Operation plans (`docs/guides/operation-plans.md`): the graph of
 * objectives an engagement runs through, what is ready to dispatch, how
 * far it got, and the attack paths its findings compose. The shapes are
 * the backend's own; the interface only reads them.
 */

import type { ObjectiveRead, ProgressRead } from './generated/schema'

export type {
  AttackPath, AttackPathLink, AttackPathsRead as AttackPaths, BlockerRead as PlanBlocker, ChainReachRead as ChainReach,
  FrontierRead as PlanFrontier, ObjectiveBrief, ObjectiveRead as PlanObjective, PlanRead as Plan, ProgressRead as PlanProgress,
} from './generated/schema'

export type ObjectiveStatus = ObjectiveRead['status']

export type PlanState = ProgressRead['state']
