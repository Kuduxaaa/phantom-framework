/**
 * Compile-time checks of the interface's API types against the contract
 * generated from the backend (`generated/schema.ts`, written by
 * `python -m scripts.api_types`). Every field a type here declares must
 * exist in the response schema with a type the interface accepts; a
 * renamed field, a removed one or a widened type fails `vue-tsc`.
 * Fields a schema adds are allowed: the interface may ignore them.
 */

import type { CollectionItem, GraphQlImportResult, OpenApiImportResult, PostmanImportResult, RequestCollection } from './collectionTypes'
import type { AuthorizationDecision, CodeSource, Engagement, ScopeEntry, SequencerReport } from './types'
import type { FileAttachment, FileRevision, ResearchFile } from './fileTypes'
import type {
  AttachmentRead, DecisionRead, EngagementRead, FileRead, FileRevisionRead, ScopeEntryRead, SequencerRead, RequestCollectionRead, CollectionItemRead,
  OpenApiImportResult as OpenApiImportResultRead, PostmanImportResult as PostmanImportResultRead, GraphQlImportResult as GraphQlImportResultRead, CodeSourceRead,
} from './generated/schema'

/**
 * For each field of `Local`: present in `Remote` and assignable to the
 * local type (a field optional only because it has a default counts as
 * present: responses always carry it).
 */
type Covered<Local, Remote> = {
  [K in keyof Local]-?: K extends keyof Remote ? (Exclude<Remote[K], undefined> extends Local[K] ? true : ['field type differs', K]) : ['field missing', K]
}

type Problems<T> = { [K in keyof T]: T[K] extends true ? never : T[K] }[keyof T]

type Expect<T extends never> = T

export type ContractChecks = [
  Expect<Problems<Covered<ScopeEntry, ScopeEntryRead>>>,
  Expect<Problems<Covered<Omit<Engagement, 'today' | 'refused_now' | 'windows'>, EngagementRead>>>,
  Expect<Problems<Covered<AuthorizationDecision, DecisionRead>>>,
  Expect<Problems<Covered<FileAttachment, AttachmentRead>>>,
  Expect<Problems<Covered<ResearchFile, FileRead>>>,
  Expect<Problems<Covered<FileRevision, FileRevisionRead>>>,
  Expect<Problems<Covered<Omit<SequencerReport, 'positions' | 'fips'>, SequencerRead>>>,
  Expect<Problems<Covered<RequestCollection, RequestCollectionRead>>>,
  Expect<Problems<Covered<Omit<CollectionItem, 'settings'>, CollectionItemRead>>>,
  Expect<Problems<Covered<Omit<OpenApiImportResult, 'collection'>, OpenApiImportResultRead>>>,
  Expect<Problems<Covered<Omit<PostmanImportResult, 'collection'>, PostmanImportResultRead>>>,
  Expect<Problems<Covered<Omit<GraphQlImportResult, 'collection'>, GraphQlImportResultRead>>>,
  Expect<Problems<Covered<CodeSource, CodeSourceRead>>>,
]
