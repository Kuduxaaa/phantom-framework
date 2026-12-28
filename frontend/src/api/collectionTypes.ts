/**
 * Request collections, as returned by `/collections`
 * (`docs/guides/collections.md`).
 */

import type { TabSettings } from './repeaterTypes'

export interface RequestCollection {
  id:          number
  name:        string
  description: string | null
  item_count:  number
  created_at:  string
  updated_at:  string | null
}

export interface CollectionItem {
  id:            number
  collection_id: number
  position:      number
  name:          string
  raw:           string
  scheme:        'http' | 'https'
  host:          string | null
  port:          number | null
  settings:      TabSettings
  note:          string | null
  actor:         string
  created_at:    string
  updated_at:    string | null
}

export interface CollectionDetail extends RequestCollection {
  items: CollectionItem[]
}

export interface CollectionItemInput {
  name:      string
  raw?:      string
  scheme?:   'http' | 'https'
  host?:     string | null
  port?:     number | null
  settings?: TabSettings
  note?:     string | null
}

export interface CollectionExport {
  format:      string
  name:        string
  description: string | null
  items:       CollectionItemInput[]
}

export interface OpenApiImportResult {
  dry_run:    boolean
  operations: number
  preview:    string[]
  collection: CollectionDetail | null
}

export interface PostmanImportResult {
  dry_run:    boolean
  requests:   number
  preview:    string[]
  collection: CollectionDetail | null
}

export interface GraphQlImportResult {
  dry_run:    boolean
  operations: number
  preview:    string[]
  collection: CollectionDetail | null
}
