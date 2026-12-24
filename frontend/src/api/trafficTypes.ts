/**
 * What a scan sends, as `GET /scans/{id}/traffic` and the `scan.traffic`
 * event tell it.
 */

export interface SentRequest {
  n:           number
  ts:          number
  stage:       string
  method:      string
  url:         string
  status:      number | null
  duration_ms: number
  size:        number
  flow_id:     number | null
}

export interface SitePage {
  url:    string
  status: number | null
  mime:   string
  hits:   number
  params: string[]
  stage:  string
}

export interface ScanTraffic {
  sent:     number
  requests: SentRequest[]
  pages:    SitePage[]
}

export interface ScanTrafficEvent extends ScanTraffic {
  scan_id: number
  links:   [number, number][]
}
