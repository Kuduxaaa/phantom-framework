/**
 * The research browser (`docs/guides/research-browser.md`).
 */

export interface BrowserSession {
  pid:        number
  profile:    string
  executable: string
  started_at: string
}

export interface BrowserStatus {
  executable: string | null
  headless:   boolean
  sessions:   BrowserSession[]
  profile:    boolean
}

export interface BrowserPage {
  id:         string
  url:        string
  title:      string
  flow_id:    number | null
  host_flows: number
}

export interface BrowserCapture {
  page_id:     string
  finding_id?: number | null
  note?:       string | null
}

export interface BrowserCaptureRead {
  file:           { id: number; name: string; size: number }
  page:           BrowserPage
  attachment_id:  number | null
  linked_flow_id: number | null
}
