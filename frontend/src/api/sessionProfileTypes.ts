/**
 * Session profiles, as returned by `/session-profiles`
 * (`docs/guides/session-profiles.md`). Values go in and never come out:
 * reads carry names, scopes and the last four characters of long values.
 */

export type ProfileHealth = 'unknown' | 'healthy' | 'expired' | 'failing'

export interface ProfileCheck {
  method:        'GET' | 'HEAD' | 'POST'
  url:           string
  expect_status: number | null
  expect_text:   string | null
}

export interface SessionProfile {
  has_login?: boolean
  id:                number
  name:              string
  role:              string | null
  description:       string | null
  headers:           { name: string; hint: string }[]
  cookies:           { name: string; domain: string; path: string; host_only: boolean; hint: string }[]
  check:             ProfileCheck | null
  health:            ProfileHealth
  health_note:       string | null
  health_checked_at: string | null
  created_at:        string
  updated_at:        string | null
}

export interface SessionProfileInput {
  name:         string
  role?:        string | null
  description?: string | null
  headers?:     { name: string; value: string | null }[]
  cookies?:     { name: string; value: string | null; domain: string; path: string; host_only: boolean }[]
  check?:       ProfileCheck | null
}

export type LoginSource = 'header' | 'json' | 'regex'

export interface LoginExtract {
  name:   string
  source: LoginSource
  expr:   string
}

export interface LoginStep {
  name?:          string | null
  method:         'GET' | 'POST' | 'PUT' | 'PATCH'
  url:            string
  headers:        [string, string][]
  body?:          string | null
  extract:        LoginExtract[]
  expect_status?: number | null
}

export interface LoginApply {
  name:     string
  template: string
}

export interface LoginRecipe {
  steps:            LoginStep[]
  apply:            LoginApply[]
  refresh_minutes?: number | null
}

export interface LoginSecretRead {
  name: string
  hint: string
}

export interface LoginRead {
  profile_id:   number
  recipe:       LoginRecipe | null
  secrets:      LoginSecretRead[]
  unresolved:   string[]
  login_ran_at: string | null
}

export interface LoginUpdate {
  recipe:  LoginRecipe | null
  secrets: { name: string; value?: string | null }[]
}

export interface LoginStepResult {
  name:      string
  flow_id:   number | null
  status:    number | null
  extracted: string[]
  error:     string | null
}

export interface LoginRunRead {
  ok:      boolean
  steps:   LoginStepResult[]
  profile: SessionProfile
}
