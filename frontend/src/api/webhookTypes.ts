/**
 * Outgoing webhooks (`docs/guides/webhooks.md`).
 */

export type WebhookFormat = 'phantom' | 'slack' | 'teams' | 'discord' | 'email' | 'splunk'

export interface Webhook {
  id:         number
  name:       string
  url:        string
  mode:       'remote' | 'local'
  format:     WebhookFormat
  email_to?:  string[] | null
  events:     string[]
  enabled:    boolean
  delivered:  number
  failing:    number
  created_at: string
  updated_at: string
}

export interface WebhookSecret {
  webhook: Webhook
  secret:  string
}

export interface WebhookEvent {
  type:        string
  description: string
}

export interface WebhookInput {
  name:            string
  url:             string
  format:          WebhookFormat
  email_to?:       string[] | null
  smtp_username?:  string | null
  smtp_password?:  string | null
  auth_token?:     string | null
  events:          string[]
  local_confirmed: boolean
}

export interface WebhookDelivery {
  id:              number
  delivery_id:     string
  event:           string
  status:          'pending' | 'delivered' | 'failed'
  attempts:        number
  response_code:   number | null
  error:           string | null
  next_attempt_at: string | null
  delivered_at:    string | null
  created_at:      string
  payload:         Record<string, unknown>
}
