import type { AuditStatus, ResultStatus, Severity } from "./types";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];
export const CATEGORIES: { id: string; label: string }[] = [
  { id: "ssh", label: "SSH" },
  { id: "firewall", label: "Firewall" },
  { id: "users", label: "Users & privileges" },
  { id: "packages", label: "Packages" },
  { id: "services", label: "Services" },
  { id: "files", label: "File permissions" },
];

export function categoryLabel(id: string): string {
  return CATEGORIES.find((c) => c.id === id)?.label ?? id;
}

export const RESULT_STATUSES: ResultStatus[] = ["PASS", "FAIL", "UNKNOWN", "ERROR", "NOT_APPLICABLE"];

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatRelative(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso).getTime();
  if (Number.isNaN(d)) return "—";
  const diff = Date.now() - d;
  const abs = Math.abs(diff);
  const mins = Math.round(abs / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ${diff >= 0 ? "ago" : "from now"}`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours}h ${diff >= 0 ? "ago" : "from now"}`;
  const days = Math.round(hours / 24);
  if (days < 30) return `${days}d ${diff >= 0 ? "ago" : "from now"}`;
  return formatDate(iso);
}

export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

export function formatScore(n: number | null | undefined): string {
  return n === null || n === undefined ? "n/a" : `${n.toFixed(1)}`;
}

export function formatCoverage(n: number | null | undefined): string {
  return n === null || n === undefined ? "n/a" : `${n.toFixed(1)}%`;
}

export function percent(part: number, total: number): number {
  if (!total) return 0;
  return Math.max(0, Math.min(100, (part / total) * 100));
}

export const STATUS_LABELS: Record<string, string> = {
  PASS: "Pass",
  FAIL: "Fail",
  UNKNOWN: "Unknown",
  ERROR: "Error",
  NOT_APPLICABLE: "N/A",
};

export const AUDIT_STATUS_LABELS: Record<AuditStatus, string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  interrupted: "Interrupted",
  cancelled: "Cancelled",
};

export const CONNECTION_STATUS_LABELS: Record<string, string> = {
  untested: "Not tested",
  ok: "Connected",
  ok_pending_auth: "Host key verified",
  host_key_unverified: "Host key not pinned",
  host_key_mismatch: "Host key mismatch",
  auth_failed: "Authentication failed",
  unreachable: "Unreachable",
  target_not_allowed: "Target not allowed",
};

export const SCAN_SCOPE_LABELS: Record<string, string> = {
  container: "Worker container",
  host: "Host (direct)",
  "host-filesystem": "Host filesystem (read-only mount)",
  remote: "Remote host over SSH",
};

export function scanScopeLabel(scope: string | null | undefined): string {
  if (!scope) return "Unknown";
  return SCAN_SCOPE_LABELS[scope] ?? scope;
}

export function isActiveAudit(status: string): boolean {
  return status === "queued" || status === "running";
}

export function shortSha(sha: string | null | undefined): string {
  if (!sha) return "—";
  return `${sha.slice(0, 12)}…`;
}

export function deltaText(before: number | null, after: number | null): string {
  if (before === null || after === null) return "—";
  const d = after - before;
  return `${d > 0 ? "+" : ""}${d.toFixed(1)}`;
}

export function pluralize(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}
