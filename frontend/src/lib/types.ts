// API contract types — mirrors backend/securecheck/schemas.
export type Role = "admin" | "analyst" | "viewer";

export interface User {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  is_active: boolean;
  created_at: string;
}

export interface MeResponse {
  user: User;
  csrf_token: string;
  permissions: string[];
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export type ServerKind = "local" | "remote";

export interface Server {
  id: string;
  name: string;
  description: string;
  kind: ServerKind;
  hostname: string | null;
  port: number;
  ssh_username: string | null;
  os_info: Record<string, string | null>;
  scan_scope: string;
  connection_status: string;
  last_connection_error: string | null;
  last_connection_test_at: string | null;
  has_credential: boolean;
  has_pinned_host_key: boolean;
  created_at: string;
  updated_at: string;
}

export interface HostKey {
  id: string;
  hostname: string;
  port: number;
  key_type: string;
  fingerprint: string;
  pinned_at: string;
}

export interface ServerAuditSummary {
  id: string;
  status: AuditStatus;
  score: number | null;
  coverage: number | null;
  finished_at: string | null;
  created_at: string;
}

export interface ServerDetail extends Server {
  host_keys: HostKey[];
  recent_audits: ServerAuditSummary[];
  finding_counts: Record<string, number>;
}

export type AuditStatus = "queued" | "running" | "completed" | "failed" | "interrupted" | "cancelled";
export type ResultStatus = "PASS" | "FAIL" | "UNKNOWN" | "ERROR" | "NOT_APPLICABLE";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface AuditSummaryShape {
  counts: Record<string, number>;
  applicable_rules?: number;
  weighted_total?: number;
  weighted_passed?: number;
  score?: number | null;
  coverage?: number | null;
  weights?: Record<string, number>;
  formula?: string;
  note?: string;
}

export interface Audit {
  id: string;
  server_id: string;
  server_name: string;
  owner_id: string;
  status: AuditStatus;
  categories: string[];
  progress: number;
  total_rules: number;
  executed_rules: number;
  score: number | null;
  coverage: number | null;
  scan_scope: string;
  summary: Partial<AuditSummaryShape>;
  error_message: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  heartbeat_at: string | null;
}

export interface Evidence {
  source: string;
  description: string;
  excerpt: string;
}

export interface AuditResult {
  id: string;
  rule_id: string;
  rule_name: string;
  category: string;
  severity: Severity;
  status: ResultStatus;
  title: string;
  description: string;
  expected: string;
  actual: string;
  evidence: Evidence[];
  recommendation: string;
  error: string | null;
  weight: number;
  duration_ms: number;
  checked_at: string;
}

export interface CompareEntry {
  rule_id: string;
  title: string;
  category: string;
  severity: Severity;
  before: ResultStatus | null;
  after: ResultStatus | null;
  change: "regressed" | "fixed" | "new" | "removed" | "changed" | "unchanged";
}

export interface CompareResponse {
  audit_id: string;
  other_audit_id: string;
  before_score: number | null;
  after_score: number | null;
  before_coverage: number | null;
  after_coverage: number | null;
  counts: Record<string, number>;
  entries: CompareEntry[];
}

export interface Finding {
  id: string;
  server_id: string;
  server_name: string;
  rule_id: string;
  audit_id: string | null;
  category: string;
  severity: Severity;
  status: "open" | "resolved";
  result_status: ResultStatus;
  title: string;
  description: string;
  expected: string;
  actual: string;
  evidence: Evidence[];
  recommendation: string;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  times_seen: number;
}

export interface Report {
  id: string;
  audit_id: string;
  format: "json" | "pdf";
  status: string;
  size_bytes: number;
  sha256: string;
  metadata: Record<string, unknown>;
  created_at: string;
  download_url: string;
}

export interface Rule {
  rule_id: string;
  name: string;
  category: string;
  severity: Severity;
  description: string;
  expected: string;
  handler: string;
  recommendation: string;
  platforms: string[];
  enabled: boolean;
  schema_version: number;
  source_file: string;
  ruleset_hash: string;
  check: Record<string, unknown>;
  updated_at: string;
}

export interface SettingsInfo {
  app_name: string;
  environment: string;
  local_scan_mode: string;
  allow_loopback_targets: boolean;
  block_private_targets: boolean;
  session_ttl_seconds: number;
  login_max_attempts: number;
  login_window_seconds: number;
  api_max_requests: number;
  api_window_seconds: number;
  stale_job_seconds: number;
  scanner_command_timeout: number;
  scanner_connect_timeout: number;
  scanner_version: string;
  scanner_schema_version: number;
  score_weights: Record<string, number>;
  encryption_configured: boolean;
  cookie_secure: boolean;
}

export interface AuditLogEntry {
  id: number;
  user_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  ip_address: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface ConnectionTestResponse {
  ok: boolean;
  mode: string;
  message: string;
  presented_fingerprint: string | null;
  presented_key_type: string | null;
  pinned: boolean;
  match: boolean;
  requires_pin: boolean;
  scan_scope: string | null;
  os_pretty: string | null;
  kernel: string | null;
  hostname: string | null;
  notes: string[];
}
