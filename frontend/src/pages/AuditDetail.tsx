import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { apiDownload, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  useAudit,
  useAuditAction,
  useAuditResults,
  useAudits,
  useCompare,
  useCreateReport,
} from "../lib/queries";
import {
  CATEGORIES,
  RESULT_STATUSES,
  SEVERITY_ORDER,
  categoryLabel,
  deltaText,
  formatDate,
  formatRelative,
  formatScore,
  isActiveAudit,
  scanScopeLabel,
} from "../lib/format";
import type { AuditResult } from "../lib/types";
import { PageHeader } from "../components/layout";
import { AuditStatusBadge, ScopeBadge, StatusBadge, SeverityBadge } from "../components/badges";
import { ScoreSummaryCard } from "../components/charts";
import { ResultDetail } from "../components/evidence";
import { Pagination } from "../components/pagination";
import { useToast } from "../components/toast";
import {
  Alert,
  Button,
  Card,
  CardContent,
  CardHeader,
  EmptyState,
  ErrorState,
  ProgressBar,
  Select,
  Spinner,
  Table,
  Td,
  Th,
} from "../components/ui";

const PAGE_SIZE = 25;

export default function AuditDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const toast = useToast();
  const { can } = useAuth();
  const audit = useAudit(id);
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [offset, setOffset] = useState(0);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [otherAudit, setOtherAudit] = useState("");
  const [showUnchanged, setShowUnchanged] = useState(false);

  const results = useAuditResults(
    id,
    {
      limit: PAGE_SIZE,
      offset,
      status: statusFilter || undefined,
      severity: severityFilter || undefined,
      category: categoryFilter || undefined,
    },
    audit.data?.status === "completed",
  );
  const completedAudits = useAudits(
    { server_id: audit.data?.server_id, status: "completed", limit: 50 },
    { refetchInterval: false },
  );
  const compare = useCompare(otherAudit ? id : undefined, otherAudit || undefined);
  const report = useCreateReport();
  const action = useAuditAction("retry");
  const cancel = useAuditAction("cancel");
  const del = useAuditAction("delete");

  if (audit.isPending) return <Spinner label="Loading audit" />;
  if (audit.isError || !audit.data) {
    return (
      <div className="space-y-4">
        <ErrorState error={audit.error ?? new Error("Audit not found")} onRetry={() => audit.refetch()} />
        <Link to="/audits" className="text-sm text-accent hover:underline">Back to audits</Link>
      </div>
    );
  }
  const a = audit.data;
  const active = isActiveAudit(a.status);
  const completed = a.status === "completed";

  const downloadBlob = async (url: string, fallbackName: string) => {
    const { blob, filename } = await apiDownload(url);
    const href = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = href;
    link.download = filename ?? fallbackName;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(href);
  };

  const onReport = async (format: "json" | "pdf") => {
    try {
      const rep = await report.mutateAsync({ audit_id: a.id, format });
      toast.push("success", `${format.toUpperCase()} report generated`, `${rep.size_bytes} bytes · sha256 ${rep.sha256.slice(0, 12)}…`);
      await downloadBlob(rep.download_url, `securecheck-report-${a.id}.${format}`);
    } catch (err) {
      toast.push("error", "Report generation failed", errorMessage(err));
    }
  };

  const onAction = async (kind: "retry" | "cancel" | "delete") => {
    try {
      if (kind === "retry") await action.mutateAsync(a.id);
      if (kind === "cancel") await cancel.mutateAsync(a.id);
      if (kind === "delete") {
        await del.mutateAsync(a.id);
        toast.push("success", "Audit deleted", a.id);
        navigate("/audits");
        return;
      }
      toast.push("success", kind === "retry" ? "Audit retried" : "Cancellation requested", "The job status refreshes automatically.");
      await audit.refetch();
    } catch (err) {
      toast.push("error", `Could not ${kind} audit`, errorMessage(err));
    }
  };

  const resetPage = () => setOffset(0);

  return (
    <div className="space-y-5">
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            Audit <span className="font-mono text-base text-muted">{a.id.slice(0, 8)}</span>
            <AuditStatusBadge status={a.status} />
            {a.scan_scope && <ScopeBadge scope={a.scan_scope} label={scanScopeLabel(a.scan_scope)} />}
          </span>
        }
        description={
          <>
            <Link to={`/servers/${a.server_id}`} className="font-medium text-accent hover:underline">{a.server_name || "server"}</Link>
            {" · "}
            categories: {a.categories.map(categoryLabel).join(", ") || "all"}
            {" · "}
            created {formatDate(a.created_at)}
          </>
        }
        actions={
          <>
            {completed && can("reports:create") && (
              <>
                <Button variant="outline" icon="download" onClick={() => onReport("json")} loading={report.isPending && report.variables?.format === "json"}>
                  JSON report
                </Button>
                <Button variant="outline" icon="download" onClick={() => onReport("pdf")} loading={report.isPending && report.variables?.format === "pdf"}>
                  PDF report
                </Button>
              </>
            )}
            {["failed", "interrupted", "cancelled"].includes(a.status) && can("audits:retry") && (
              <Button icon="refresh" onClick={() => onAction("retry")} loading={action.isPending}>Retry audit</Button>
            )}
            {active && can("audits:create") && (
              <Button variant="outline" onClick={() => onAction("cancel")} loading={cancel.isPending}>Cancel</Button>
            )}
            {!active && can("audits:delete") && (
              <Button variant="ghost" icon="trash" onClick={() => onAction("delete")} loading={del.isPending}>Delete</Button>
            )}
          </>
        }
      />

      <Link to="/audits" className="inline-flex items-center gap-1 text-xs text-muted hover:text-accent">
        <span aria-hidden>←</span> All audits
      </Link>

      {active && (
        <Card>
          <CardHeader title="Audit in progress" subtitle="This page refreshes automatically while the worker runs the ruleset." />
          <CardContent className="space-y-3">
            <ProgressBar value={a.progress} label="Audit progress" />
            <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted">
              <span>Executed rules: <span className="font-medium text-fg">{a.executed_rules}</span> of {a.total_rules || "?"}</span>
              <span>Started: {formatRelative(a.started_at)}</span>
              <span>Last worker heartbeat: {formatRelative(a.heartbeat_at)}</span>
            </div>
            {a.status === "running" && a.heartbeat_at && Date.now() - new Date(a.heartbeat_at).getTime() > 120_000 && (
              <Alert tone="warning" title="Worker heartbeat is stale">
                The worker has not reported progress recently. If the worker restarted or crashed, the job will be marked
                interrupted and can be retried (scanning is read-only, so retrying is safe).
              </Alert>
            )}
            {a.status === "queued" && (
              <p className="text-xs text-muted">The job is queued and will start when a worker picks it up. A queued job can be cancelled.</p>
            )}
          </CardContent>
        </Card>
      )}

      {["failed", "interrupted", "cancelled"].includes(a.status) && (
        <Alert tone={a.status === "failed" ? "danger" : "warning"} title={a.status === "failed" ? "Audit failed" : `Audit ${a.status}`}>
          {a.error_message || "The audit did not complete."}
          {["failed", "interrupted", "cancelled"].includes(a.status) && can("audits:retry") && (
            <span> Retrying is safe: SecureCheck never modifies the target.</span>
          )}
        </Alert>
      )}

      {completed && (
        <ScoreSummaryCard score={a.score} coverage={a.coverage} summary={a.summary} scanScope={a.scan_scope} />
      )}

      {completed && (
        <Card>
          <CardHeader
            title="Rule results"
            subtitle={`${a.executed_rules} of ${a.total_rules} rules executed · click a row to see evidence`}
            actions={
              <div className="flex flex-wrap gap-2">
                <Select
                  aria-label="Filter by result status"
                  className="h-8 w-36 text-xs"
                  value={statusFilter}
                  onChange={(e) => { setStatusFilter(e.target.value); resetPage(); }}
                >
                  <option value="">All statuses</option>
                  {RESULT_STATUSES.map((s) => (
                    <option key={s} value={s}>{s.replace("_", " ")}</option>
                  ))}
                </Select>
                <Select
                  aria-label="Filter by severity"
                  className="h-8 w-32 text-xs"
                  value={severityFilter}
                  onChange={(e) => { setSeverityFilter(e.target.value); resetPage(); }}
                >
                  <option value="">All severities</option>
                  {SEVERITY_ORDER.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </Select>
                <Select
                  aria-label="Filter by category"
                  className="h-8 w-40 text-xs"
                  value={categoryFilter}
                  onChange={(e) => { setCategoryFilter(e.target.value); resetPage(); }}
                >
                  <option value="">All categories</option>
                  {CATEGORIES.map((c) => (
                    <option key={c.id} value={c.id}>{c.label}</option>
                  ))}
                </Select>
              </div>
            }
          />
          {results.isPending ? (
            <Spinner label="Loading results" />
          ) : results.isError ? (
            <ErrorState error={results.error} onRetry={() => results.refetch()} />
          ) : !results.data || results.data.items.length === 0 ? (
            <EmptyState icon="search" title="No results match these filters" description="Clear the filters to see all rule results." />
          ) : (
            <>
              <Table>
                <thead>
                  <tr>
                    <Th>Rule</Th>
                    <Th>Severity</Th>
                    <Th>Status</Th>
                    <Th>Actual</Th>
                    <Th className="text-right">Duration</Th>
                  </tr>
                </thead>
                <tbody>
                  {results.data.items.map((r) => (
                    <ResultRow key={r.id} r={r} expanded={expanded === r.id} onToggle={() => setExpanded(expanded === r.id ? null : r.id)} />
                  ))}
                </tbody>
              </Table>
              <Pagination total={results.data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
            </>
          )}
        </Card>
      )}

      {completed && (
        <Card>
          <CardHeader
            title="Compare with another audit"
            subtitle="Same server only. Shows which rule results changed between two completed audits."
          />
          <CardContent className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                aria-label="Select audit to compare with"
                className="w-full sm:w-80"
                value={otherAudit}
                onChange={(e) => setOtherAudit(e.target.value)}
              >
                <option value="">Select an audit…</option>
                {(completedAudits.data?.items ?? []).filter((x) => x.id !== a.id).map((x) => (
                  <option key={x.id} value={x.id}>
                    {x.id.slice(0, 8)} · score {formatScore(x.score)} · {formatRelative(x.finished_at)}
                  </option>
                ))}
              </Select>
              {compare.isFetching && <span className="text-xs text-muted">Comparing…</span>}
            </div>
            {compare.isError && <Alert tone="danger" title="Comparison failed">{errorMessage(compare.error)}</Alert>}
            {compare.data && (
              <div className="space-y-3">
                <div className="flex flex-wrap gap-3 text-xs">
                  <span className="rounded-md border border-border bg-raised px-2 py-1">
                    Score: <span className="font-medium text-fg">{formatScore(compare.data.before_score)}</span> →{" "}
                    <span className="font-medium text-fg">{formatScore(compare.data.after_score)}</span>{" "}
                    <span className="text-muted">({deltaText(compare.data.before_score, compare.data.after_score)})</span>
                  </span>
                  <span className="rounded-md border border-border bg-raised px-2 py-1">
                    Coverage: <span className="font-medium text-fg">{compare.data.before_coverage ?? "n/a"}%</span> →{" "}
                    <span className="font-medium text-fg">{compare.data.after_coverage ?? "n/a"}%</span>{" "}
                    <span className="text-muted">({deltaText(compare.data.before_coverage, compare.data.after_coverage)})</span>
                  </span>
                  {Object.entries(compare.data.counts).map(([k, v]) => (
                    <span key={k} className="rounded-md border border-border bg-raised px-2 py-1">
                      {k}: <span className="font-medium text-fg">{v}</span>
                    </span>
                  ))}
                  <label className="ml-auto flex items-center gap-1.5 text-xs text-muted">
                    <input type="checkbox" checked={showUnchanged} onChange={(e) => setShowUnchanged(e.target.checked)} />
                    show unchanged
                  </label>
                </div>
                <Table>
                  <thead>
                    <tr>
                      <Th>Rule</Th>
                      <Th>Severity</Th>
                      <Th>Before</Th>
                      <Th>After</Th>
                      <Th>Change</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {compare.data.entries
                      .filter((e) => showUnchanged || e.change !== "unchanged")
                      .map((e) => (
                        <tr key={e.rule_id}>
                          <Td>
                            <div className="font-mono text-xs text-muted">{e.rule_id}</div>
                            <div className="text-sm text-fg">{e.title}</div>
                          </Td>
                          <Td><SeverityBadge severity={e.severity} /></Td>
                          <Td>{e.before ? <StatusBadge status={e.before} /> : <span className="text-xs text-muted">—</span>}</Td>
                          <Td>{e.after ? <StatusBadge status={e.after} /> : <span className="text-xs text-muted">—</span>}</Td>
                          <Td className="text-xs font-medium capitalize">{e.change}</Td>
                        </tr>
                      ))}
                    {!showUnchanged && Object.keys(compare.data.counts).every((k) => k === "unchanged" || compare.data!.counts[k] === 0) && (
                      <tr>
                        <Td colSpan={5} className="text-center text-xs text-muted">No changes between these two audits.</Td>
                      </tr>
                    )}
                  </tbody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {!completed && !active && (
        <Card>
          <EmptyState
            icon="audit"
            title="No results for this audit"
            description="This audit did not complete, so no rule results were recorded."
            action={
              ["failed", "interrupted", "cancelled"].includes(a.status) && can("audits:retry") ? (
                <Button icon="refresh" onClick={() => onAction("retry")}>Retry audit</Button>
              ) : undefined
            }
          />
        </Card>
      )}
    </div>
  );
}

function ResultRow({ r, expanded, onToggle }: { r: AuditResult; expanded: boolean; onToggle: () => void }) {
  return (
    <>
      <tr className="cursor-pointer hover:bg-raised/50" onClick={onToggle} aria-expanded={expanded}>
        <Td>
          <div className="font-mono text-xs text-muted">{r.rule_id}</div>
          <div className="mt-0.5 text-sm font-medium text-fg">{r.title}</div>
        </Td>
        <Td><SeverityBadge severity={r.severity} /></Td>
        <Td><StatusBadge status={r.status} /></Td>
        <Td className="max-w-[320px] text-xs text-muted"><span className="line-clamp-2">{r.actual}</span></Td>
        <Td className="whitespace-nowrap text-right text-xs text-muted">{r.duration_ms.toFixed(1)} ms</Td>
      </tr>
      {expanded && (
        <tr>
          <Td colSpan={5} className="bg-raised/30">
            <ResultDetail
              data={{
                rule_id: r.rule_id,
                title: r.title,
                status: r.status,
                severity: r.severity,
                description: r.description,
                expected: r.expected,
                actual: r.actual,
                recommendation: r.recommendation,
                error: r.error,
                evidence: r.evidence,
              }}
            />
          </Td>
        </tr>
      )}
    </>
  );
}
