import type { AuditSummaryShape, Severity } from "../lib/types";
import { SEVERITY_ORDER, formatCoverage, formatScore, percent } from "../lib/format";
import { ScopeBadge } from "./badges";
import { Card, cn } from "./ui";
import { scanScopeLabel } from "../lib/format";

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: "bg-rose-600",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-sky-500",
  info: "bg-slate-400",
};

export function Donut({ score, coverage, size = 136 }: { score: number | null | undefined; coverage: number | null | undefined; size?: number }) {
  const r1 = 52;
  const r2 = 38;
  const c1 = 2 * Math.PI * r1;
  const c2 = 2 * Math.PI * r2;
  const s = score ?? 0;
  const cov = coverage ?? 0;
  const scoreTone = score === null || score === undefined ? "#64748b" : s >= 80 ? "#10b981" : s >= 60 ? "#f59e0b" : "#f43f5e";
  return (
    <svg width={size} height={size} viewBox="0 0 120 120" role="img" aria-label={`Score ${formatScore(score)}, coverage ${formatCoverage(coverage)}`}>
      <circle cx="60" cy="60" r={r1} fill="none" stroke="rgb(var(--raised))" strokeWidth="9" />
      {score !== null && score !== undefined && (
        <circle
          cx="60"
          cy="60"
          r={r1}
          fill="none"
          stroke={scoreTone}
          strokeWidth="9"
          strokeLinecap="round"
          strokeDasharray={`${(c1 * s) / 100} ${c1}`}
          transform="rotate(-90 60 60)"
        />
      )}
      <circle cx="60" cy="60" r={r2} fill="none" stroke="rgb(var(--raised))" strokeWidth="5" />
      {coverage !== null && coverage !== undefined && (
        <circle
          cx="60"
          cy="60"
          r={r2}
          fill="none"
          stroke="#0ea5e9"
          strokeWidth="5"
          strokeLinecap="round"
          strokeDasharray={`${(c2 * cov) / 100} ${c2}`}
          transform="rotate(-90 60 60)"
        />
      )}
      <text x="60" y="60" textAnchor="middle" className="fill-fg" style={{ fontSize: 22, fontWeight: 600 }}>
        {formatScore(score)}
      </text>
      <text x="60" y="74" textAnchor="middle" className="fill-muted" style={{ fontSize: 9 }}>
        score / 100
      </text>
    </svg>
  );
}

export function DonutLegend({ score, coverage }: { score: number | null | undefined; coverage: number | null | undefined }) {
  const s = score ?? 0;
  const scoreTone = score === null || score === undefined ? "#64748b" : s >= 80 ? "#10b981" : s >= 60 ? "#f59e0b" : "#f43f5e";
  return (
    <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1 text-[11px] text-muted">
      <span className="flex items-center gap-1.5">
        <span className="inline-block h-2 w-2 rounded-full" style={{ background: scoreTone }} aria-hidden />
        score {formatScore(score)}
      </span>
      <span className="flex items-center gap-1.5">
        <span className="inline-block h-2 w-2 rounded-full bg-sky-500" aria-hidden />
        coverage {formatCoverage(coverage)}
      </span>
    </div>
  );
}

export function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const total = SEVERITY_ORDER.reduce((acc, s) => acc + (counts[s] ?? 0), 0);
  return (
    <div className="space-y-2.5">
      {SEVERITY_ORDER.map((sev) => {
        const n = counts[sev] ?? 0;
        const width = total ? percent(n, total) : 0;
        return (
          <div key={sev} className="flex items-center gap-3">
            <span className="w-16 text-xs capitalize text-muted">{sev}</span>
            <div className="h-2 flex-1 overflow-hidden rounded-full bg-raised">
              <div className={cn("h-full rounded-full", SEVERITY_COLORS[sev])} style={{ width: `${n ? Math.max(width, 3) : 0}%` }} />
            </div>
            <span className="w-10 text-right text-xs font-medium tabular-nums text-fg">{n}</span>
          </div>
        );
      })}
      {total === 0 && <p className="text-xs text-muted">No open findings in the selected scope.</p>}
    </div>
  );
}

export function ScoreSummaryCard({
  score,
  coverage,
  summary,
  scanScope,
}: {
  score: number | null | undefined;
  coverage: number | null | undefined;
  summary: Partial<AuditSummaryShape>;
  scanScope?: string;
}) {
  const counts = summary.counts ?? {};
  const weights = summary.weights ?? {};
  return (
    <Card className="p-5">
      <div className="grid gap-5 md:grid-cols-[170px_1fr]">
        <div className="flex flex-col items-center justify-center gap-1">
          <Donut score={score} coverage={coverage} />
          <DonutLegend score={score} coverage={coverage} />
          <div className="flex flex-wrap justify-center gap-1">
            {["PASS", "FAIL", "UNKNOWN", "ERROR", "NOT_APPLICABLE"].map((k) => (
              <span key={k} className="rounded border border-border bg-raised px-1.5 py-0.5 text-[10px] tabular-nums text-muted">
                {k}: {counts[k] ?? 0}
              </span>
            ))}
          </div>
        </div>
        <div className="min-w-0 space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-sm font-semibold text-fg">Assessment</h2>
            {scanScope && <ScopeBadge scope={scanScope} label={scanScopeLabel(scanScope)} />}
          </div>
          <p className="text-xs leading-5 text-muted">
            Score is weighted by severity over PASS/FAIL results only. Coverage is the share of applicable rules that
            produced a decisive PASS or FAIL. UNKNOWN and ERROR results are never counted as passing.
          </p>
          {summary.weighted_total !== undefined && summary.weighted_total !== null && (
            <p className="text-xs text-muted">
              Passed severity weight <span className="font-medium text-fg">{summary.weighted_passed ?? 0}</span> of{" "}
              <span className="font-medium text-fg">{summary.weighted_total}</span> evaluated.
              {weights.critical !== undefined && (
                <> Weights: critical {weights.critical}, high {weights.high}, medium {weights.medium}, low {weights.low}, info {weights.info}.</>
              )}
            </p>
          )}
          {summary.formula && (
            <details className="text-xs text-muted">
              <summary className="cursor-pointer select-none font-medium text-fg/80">How the score is calculated</summary>
              <p className="mt-1.5 leading-5">{summary.formula}</p>
              {summary.note && <p className="mt-1.5 leading-5">{summary.note}</p>}
            </details>
          )}
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs leading-5 text-amber-800 dark:text-amber-300">
            A high score does not mean the server is secure. Check coverage and the individual findings before drawing
            conclusions.
          </div>
        </div>
      </div>
    </Card>
  );
}
