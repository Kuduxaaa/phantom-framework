/**
 * DTO adapters.
 *
 * Convert backend payloads (lower-case enums, ISO strings) into the
 * interface's domain types (upper-case enums, Date objects), so components
 * keep working with the shapes they were designed around.
 */

import type {
  FindingStatus as ApiFindingStatus,
  Finding as ApiFinding,
  FlowSummary,
  Scan as ApiScan,
  Signature as ApiSignature,
  Target as ApiTarget,
  Vault as ApiVault,
} from './types'
import type {
  Finding,
  FindingStatus,
  PlatformType,
  ProxyEntry,
  ScanRecord,
  ScanStatus,
  Severity,
  SignatureTemplate,
  Target,
  TargetStatus,
  TargetType,
  Vault,
} from '@/types'

/**
 * Parse an optional ISO timestamp.
 */
export function toDate(value: string | null | undefined): Date | null {
  return value ? new Date(value) : null
}

/**
 * Upper-case an API enum value.
 */
function upper<T extends string>(value: string): T {
  return value.toUpperCase() as T
}

/**
 * Lower-case a UI enum value for the API.
 */
export function lower<T extends string>(value: string): T {
  return value.toLowerCase() as T
}

export function toVault(dto: ApiVault): Vault {
  const severity = dto.stats?.by_severity ?? {}

  return {
    id:            dto.id,
    name:          dto.name,
    platform:      upper<PlatformType>(dto.platform),
    target_domain: dto.target_domain,
    program_url:   dto.program_url ?? undefined,
    scope_rules:   dto.scope_rules,
    scope_enabled: dto.scope_enabled,
    avatar_color:   dto.avatar_color ?? null,
    avatar_version: dto.avatar_version ?? null,
    created_at:    toDate(dto.created_at),
    last_activity: toDate(dto.stats?.last_activity),
    stats: {
      targets:       dto.stats?.targets ?? 0,
      findings:      dto.stats?.findings ?? 0,
      critical:      severity.critical ?? 0,
      high:          severity.high ?? 0,
      medium:        severity.medium ?? 0,
      low:           severity.low ?? 0,
      info:          severity.info ?? 0,
      scans_running: dto.stats?.active_scans ?? 0,
    },
  }
}

export function toTarget(dto: ApiTarget): Target {
  return {
    id:              dto.id,
    vault_id:        dto.vault_id,
    identifier:      dto.identifier,
    target_type:     upper<TargetType>(dto.target_type),
    status:          upper<TargetStatus>(dto.status),
    is_wildcard:     dto.is_wildcard,
    ip_address:      dto.ip_address,
    tech_stack:      dto.tech_stack ?? [],
    risk_score:      dto.risk_score,
    description:     dto.description,
    last_scanned_at: toDate(dto.last_scanned_at),
    created_at:      toDate(dto.created_at),
    assets_count:    0,
    findings_count:  dto.findings_count,
  }
}

export function toFinding(dto: ApiFinding): Finding {
  return {
    id:                 dto.id,
    target_id:          dto.target_id,
    target_identifier:  dto.target_identifier,
    scan_id:            dto.scan_id,
    signature_pk:       dto.signature_id,
    signature_id:       dto.evidence?.signature_id ?? null,
    title:              dto.title,
    severity:           upper<Severity>(dto.severity),
    status:             upper<FindingStatus>(dto.status),
    cvss_score:         dto.cvss_score,
    cvss_vector:        dto.cvss_vector ?? null,
    cvss_version:       dto.cvss_version ?? null,
    cvss_source:        dto.cvss_source ?? null,
    severity_rationale: dto.severity_rationale ?? null,
    assignee:           dto.assignee ?? null,
    is_duplicate:       dto.is_duplicate ?? false,
    source:             dto.source ?? (dto.scan_id !== null && dto.scan_id !== undefined ? 'scan' : 'manual'),
    confidence:         dto.confidence ?? 'firm',
    app_version:        dto.app_version ?? null,
    external_report_id: dto.external_report_id ?? null,
    scope_version:      dto.scope_version ?? null,
    scope_rules:        dto.scope_rules ?? null,
    scope_in:           dto.scope_in ?? null,
    duplicate_of_id:    dto.duplicate_of_id ?? null,
    cve_id:             dto.cve_id,
    cwe_id:             dto.cwe_id,
    standards:          dto.standards ?? [],
    remediation_due:    dto.remediation_due ?? null,
    risk_accepted_reason: dto.risk_accepted_reason ?? null,
    risk_accepted_by:   dto.risk_accepted_by ?? null,
    risk_accepted_until: dto.risk_accepted_until ?? null,
    risk_accepted:      dto.risk_accepted ?? false,
    overdue:            dto.overdue ?? false,
    affected_url:       dto.affected_url ?? '',
    affected_parameter: dto.affected_parameter,
    description:        dto.description ?? '',
    poc:                dto.poc ?? '',
    remediation:        dto.remediation ?? '',
    evidence:           dto.evidence,
    created_at:         toDate(dto.created_at) ?? new Date(),
    updated_at:         toDate(dto.updated_at),
    reported_at:        toDate(dto.reported_at),
    bounty_amount:      dto.bounty_amount ?? undefined,
  }
}

export function toFindingStatus(status: FindingStatus): ApiFindingStatus {
  return lower<ApiFindingStatus>(status)
}

export function toScan(dto: ApiScan): ScanRecord {
  return {
    id:                dto.id,
    target_id:         dto.target_id,
    target_identifier: dto.target_identifier ?? '',
    status:            upper<ScanStatus>(dto.status),
    url:               dto.config.url ?? '',
    engines:           dto.config.engines ?? [],
    config:            dto.config,
    summary:           dto.result_summary,
    error_message:     dto.error_message,
    findings_count:    dto.findings_count,
    environment_id:    dto.environment_id ?? null,
    started_at:        toDate(dto.started_at),
    completed_at:      toDate(dto.completed_at),
    duration_seconds:  dto.duration_seconds,
    created_at:        toDate(dto.created_at) ?? new Date(),
  }
}

export function toProxyEntry(dto: FlowSummary): ProxyEntry {
  return {
    id:          dto.id,
    ts:          dto.created_at ? new Date(dto.created_at).getTime() : Date.now(),
    method:      dto.method as ProxyEntry['method'],
    scheme:      dto.scheme,
    host:        dto.host,
    port:        dto.port,
    path:        dto.query ? `${dto.path}?${dto.query}` : dto.path,
    status:      dto.status_code ?? 0,
    size:        dto.response_size,
    dur:         dto.duration_ms ?? 0,
    mime:        dto.mime_type ?? '',
    is_https:    dto.scheme === 'https',
    in_scope:    dto.in_scope,
    error:       dto.error,
    source:      dto.source,
    import_batch: dto.import_batch ?? null,
    label:        dto.session_label ?? null,
    intercepted: dto.intercepted,
    edited:      dto.edited,
    bookmarked:  dto.bookmarked ?? false,
    tag_ids:     dto.tag_ids ?? [],
    kind:        dto.kind ?? 'http',
    ws:          dto.websocket ?? null,
  }
}

export function toTemplate(dto: ApiSignature): SignatureTemplate {
  return {
    id:              String(dto.id),
    pk:              dto.id,
    signature_id:    dto.signature_id,
    name:            dto.name,
    severity:        dto.severity,
    category:        dto.source === 'user' ? 'custom' : dto.category ?? 'general',
    tags:            dto.tags,
    is_active:       dto.is_active,
    execution_count: dto.execution_count,
    success_count:   dto.success_count,
    version:         dto.version,
    author:          dto.author ?? '',
    description:     dto.description ?? '',
    source:          dto.source,
  }
}
