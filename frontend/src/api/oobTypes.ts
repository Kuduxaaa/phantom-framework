/**
 * Out-of-band callbacks (`docs/guides/oob.md`).
 */

export interface OobStatus {
  available: boolean
  base_url:  string | null
  saved:     boolean
  local_url: string | null
}

export interface OobToken {
  token:        string
  url:          string
  label:        string
  created_at:   string
  interactions: number
  last_at:      string | null
}

export interface OobInteraction {
  protocol: string
  method:   string
  path:     string
  headers:  [string, string][]
  body:     string
  remote:   string
  at:       string
}

export interface OobTokenDetail extends OobToken {
  items: OobInteraction[]
}
