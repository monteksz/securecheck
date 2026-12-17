import type { Evidence } from "../lib/types";
import { StatusBadge, SeverityBadge } from "./badges";
import { cn } from "./ui";

export function EvidenceList({ evidence }: { evidence: Evidence[] }) {
  if (!evidence || evidence.length === 0) {
    return <p className="text-xs text-muted">No evidence recorded for this result.</p>;
  }
  return (
    <ol className="space-y-2">
      {evidence.map((ev, i) => (
        <li key={i} className="rounded-lg border border-border bg-raised/60 p-3">
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted">
            <span className="rounded border border-border bg-surface px-1.5 py-0.5 font-mono text-[11px] text-fg/80">
              {ev.source}
            </span>
            <span>{ev.description}</span>
          </div>
          {ev.excerpt && (
            <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-words font-mono text-[11.5px] leading-5 text-fg/85">
              {ev.excerpt}
            </pre>
          )}
        </li>
      ))}
    </ol>
  );
}

export interface DetailData {
  rule_id: string;
  title: string;
  status: string;
  severity: string;
  description: string;
  expected: string;
  actual: string;
  recommendation: string;
  error?: string | null;
  evidence: Evidence[];
}

export function ResultDetail({ data }: { data: DetailData }) {
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs text-muted">{data.rule_id}</span>
          <StatusBadge status={data.status} />
          <SeverityBadge severity={data.severity} />
        </div>
        {data.description && <p className="text-xs leading-5 text-muted">{data.description}</p>}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Actual</h3>
          <p className="mt-1 whitespace-pre-wrap break-words text-sm text-fg">{data.actual || "—"}</p>
        </div>
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Expected</h3>
          <p className="mt-1 whitespace-pre-wrap break-words text-sm text-fg/90">{data.expected || "—"}</p>
        </div>
        {data.error && (
          <div>
            <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Error</h3>
            <p className="mt-1 break-words font-mono text-xs text-rose-600 dark:text-rose-400">{data.error}</p>
          </div>
        )}
        {data.recommendation && (
          <div>
            <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Recommendation (manual action)</h3>
            <p className="mt-1 text-sm leading-6 text-fg/90">{data.recommendation}</p>
            <p className="mt-1 text-[11px] text-muted">SecureCheck never applies recommendations automatically.</p>
          </div>
        )}
      </div>
      <div className="min-w-0">
        <h3 className={cn("mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted")}>Evidence</h3>
        <EvidenceList evidence={data.evidence} />
      </div>
    </div>
  );
}
