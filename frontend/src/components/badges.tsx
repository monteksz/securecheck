import type { ReactNode } from "react";
import { AUDIT_STATUS_LABELS, STATUS_LABELS } from "../lib/format";
import type { Severity } from "../lib/types";
import { cn } from "./ui";

const base = "inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-0.5 text-[11px] font-medium";

const resultStyles: Record<string, string> = {
  PASS: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  FAIL: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
  UNKNOWN: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  ERROR: "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  NOT_APPLICABLE: "border-border bg-raised text-muted",
};

export function StatusBadge({ status }: { status: string }) {
  return <span className={cn(base, resultStyles[status] ?? resultStyles.NOT_APPLICABLE)}>{STATUS_LABELS[status] ?? status}</span>;
}

const severityStyles: Record<Severity, string> = {
  critical: "border-rose-600/40 bg-rose-600/15 text-rose-700 dark:text-rose-300",
  high: "border-orange-500/40 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  medium: "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
  low: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  info: "border-border bg-raised text-muted",
};

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const s = (severity as Severity) in severityStyles ? (severity as Severity) : "info";
  return (
    <span className={cn(base, severityStyles[s], "capitalize")}>
      {s}
    </span>
  );
}

const auditStyles: Record<string, string> = {
  completed: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  failed: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
  interrupted: "border-orange-500/30 bg-orange-500/10 text-orange-700 dark:text-orange-300",
  running: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
  queued: "border-border bg-raised text-muted",
  cancelled: "border-border bg-raised text-muted",
};

export function AuditStatusBadge({ status }: { status: string }) {
  const active = status === "running" || status === "queued";
  return (
    <span className={cn(base, auditStyles[status] ?? auditStyles.queued)}>
      {active && <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" aria-hidden />}
      {AUDIT_STATUS_LABELS[status as keyof typeof AUDIT_STATUS_LABELS] ?? status}
    </span>
  );
}

const connectionStyles: Record<string, string> = {
  ok: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  ok_pending_auth: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
  untested: "border-border bg-raised text-muted",
};

export function ConnectionBadge({ status, label }: { status: string; label: string }) {
  const tone =
    connectionStyles[status] ??
    (status === "host_key_unverified"
      ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
      : status === "host_key_mismatch" || status === "auth_failed" || status === "unreachable" || status === "target_not_allowed"
        ? "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300"
        : connectionStyles.untested);
  return <span className={cn(base, tone)}>{label}</span>;
}

export function ScopeBadge({ scope, label }: { scope: string; label: string }) {
  const tone =
    scope === "container"
      ? "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300"
      : scope === "host"
        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
        : scope === "remote" || scope === "host-filesystem"
          ? "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300"
          : "border-border bg-raised text-muted";
  return (
    <span className={cn(base, tone)} title="The system scope that was actually inspected">
      {label}
    </span>
  );
}

export function Tag({ children, className }: { children: ReactNode; className?: string }) {
  return <span className={cn(base, "border-border bg-raised text-muted", className)}>{children}</span>;
}
