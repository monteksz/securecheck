import { useQueries } from "@tanstack/react-query";
import { Link, useNavigate } from "react-router-dom";
import { apiFetch } from "../lib/api";
import { useAudits, useFindings, useServers } from "../lib/queries";
import { SEVERITY_ORDER, formatRelative, formatScore, formatCoverage, scanScopeLabel, categoryLabel } from "../lib/format";
import type { Finding, Page } from "../lib/types";
import { PageHeader } from "../components/layout";
import { SeverityBars, ScoreSummaryCard } from "../components/charts";
import { AuditStatusBadge, SeverityBadge, ScopeBadge, StatusBadge } from "../components/badges";
import { Alert, Button, Card, CardContent, CardHeader, EmptyState, ErrorState, Kpi, Spinner, Table, Td, Th } from "../components/ui";
import { Icon } from "../components/icons";

export default function OverviewPage() {
  const navigate = useNavigate();
  const servers = useServers({ limit: 200 });
  const audits = useAudits({ limit: 8 });
  const openFindings = useFindings({ limit: 5, status: "open" });

  const severityQueries = useQueries({
    queries: SEVERITY_ORDER.map((sev) => ({
      queryKey: ["findings", "severity-count", sev],
      queryFn: () => apiFetch<Page<Finding>>("/findings", { params: { severity: sev, status: "open", limit: 1 } }),
    })),
  });

  if (servers.isPending || audits.isPending || openFindings.isPending) return <Spinner label="Loading overview" />;
  if (servers.isError) return <ErrorState error={servers.error} onRetry={() => servers.refetch()} />;
  if (audits.isError) return <ErrorState error={audits.error} onRetry={() => audits.refetch()} />;

  const serverItems = servers.data?.items ?? [];
  const auditItems = audits.data?.items ?? [];
  const connected = serverItems.filter((s) => s.connection_status === "ok").length;
  const containerScoped = serverItems.filter((s) => s.scan_scope === "container");
  const latestCompleted = auditItems.find((a) => a.status === "completed");
  const severityCounts: Record<string, number> = {};
  SEVERITY_ORDER.forEach((sev, i) => {
    severityCounts[sev] = severityQueries[i]?.data?.total ?? 0;
  });
  const openTotal = severityQueries.reduce((acc, q) => acc + (q.data?.total ?? 0), 0);
  const recent = openFindings.data?.items ?? [];

  return (
    <div className="space-y-5">
      <PageHeader
        title="Overview"
        description="Fleet-wide posture from registered servers and recent audit activity. Every number here is computed from stored audit results."
        actions={
          <>
            <Button variant="outline" icon="servers" onClick={() => navigate("/servers")}>
              Servers
            </Button>
            <Button icon="plus" onClick={() => navigate("/servers?add=1")}>
              Add server
            </Button>
          </>
        }
      />

      {containerScoped.length > 0 && (
        <Alert tone="warning" title="Container-scoped local scans">
          {containerScoped.length} registered local target{containerScoped.length === 1 ? " is scoped to" : "s are scoped to"} the
          worker container, not the physical host. Those results do not describe the host operating system. Configure
          <span className="font-mono"> SECURECHECK_LOCAL_SCAN_MODE=host </span> or the host-filesystem overlay for
          host-level coverage.
        </Alert>
      )}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Kpi label="Total servers" value={servers.data?.total ?? 0} hint={`${connected} connected`} icon="servers" />
        <Kpi label="Connected servers" value={connected} hint={`of ${serverItems.length} loaded`} icon="check" />
        <Kpi label="Total audits" value={audits.data?.total ?? 0} hint={`${auditItems.length} most recent shown`} icon="audit" />
        <Kpi
          label="Open findings"
          value={openTotal}
          hint={latestCompleted ? `Latest assessment coverage ${formatCoverage(latestCompleted.coverage)}` : "No completed audit yet"}
          icon="findings"
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <div className="self-start xl:col-span-2">
          {latestCompleted ? (
            <ScoreSummaryCard
              score={latestCompleted.score}
              coverage={latestCompleted.coverage}
              summary={latestCompleted.summary}
              scanScope={latestCompleted.scan_scope}
            />
          ) : (
            <Card>
              <EmptyState
                icon="audit"
                title="No completed audit yet"
                description="Register a server and start an audit to see an assessment here."
                action={
                  <Button size="sm" icon="plus" onClick={() => navigate("/servers?add=1")}>
                    Add server
                  </Button>
                }
              />
            </Card>
          )}
          {latestCompleted && (
            <p className="mt-2 text-xs text-muted">
              Latest completed assessment:{" "}
              <Link to={`/audits/${latestCompleted.id}`} className="font-medium text-accent hover:underline">
                {latestCompleted.server_name || "audit"} · score {formatScore(latestCompleted.score)}
              </Link>{" "}
              ({formatRelative(latestCompleted.finished_at)}).
            </p>
          )}
        </div>
        <Card>
          <CardHeader title="Findings by severity" subtitle="Open findings across visible servers" />
          <CardContent>
            <SeverityBars counts={severityCounts} />
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Card className="self-start xl:col-span-2">
          <CardHeader
            title="Recent audit activity"
            subtitle="Queued, running and finished jobs"
            actions={
              <Link to="/audits" className="text-xs font-medium text-accent hover:underline">
                View all audits
              </Link>
            }
          />
          {auditItems.length === 0 ? (
            <EmptyState icon="audit" title="No audits yet" description="Start an audit from a server detail page." />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Server</Th>
                  <Th>Status</Th>
                  <Th>Categories</Th>
                  <Th className="text-right">Score</Th>
                  <Th className="text-right">Coverage</Th>
                  <Th>Finished</Th>
                </tr>
              </thead>
              <tbody>
                {auditItems.map((a) => (
                  <tr key={a.id} className="cursor-pointer hover:bg-raised/60" onClick={() => navigate(`/audits/${a.id}`)}>
                    <Td>
                      <div className="whitespace-nowrap font-medium text-fg">{a.server_name || "—"}</div>
                      <div className="text-xs text-muted">
                        <span className="font-mono">{a.id.slice(0, 8)}</span> · {formatRelative(a.created_at)}
                      </div>
                    </Td>
                    <Td>
                      <AuditStatusBadge status={a.status} />
                    </Td>
                    <Td className="text-xs text-muted">{a.categories.map(categoryLabel).join(", ") || "all"}</Td>
                    <Td className="text-right tabular-nums">{formatScore(a.score)}</Td>
                    <Td className="text-right tabular-nums">{formatCoverage(a.coverage)}</Td>
                    <Td className="whitespace-nowrap text-xs text-muted">{formatRelative(a.finished_at)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>

        <div className="space-y-5">
          <Card>
            <CardHeader title="Recent findings" subtitle="Open findings first seen most recently" />
            {recent.length === 0 ? (
              <EmptyState icon="check" title="No open findings" description="Nothing needs attention right now." />
            ) : (
              <ul className="divide-y divide-border/60">
                {recent.map((f) => (
                  <li key={f.id} className="flex items-start gap-2.5 px-4 py-3">
                    <span className="mt-0.5 text-muted">
                      <Icon name={f.first_seen_at === f.last_seen_at ? "plus" : "refresh"} size={14} />
                    </span>
                    <div className="min-w-0">
                      <Link
                        to={`/findings/${f.id}`}
                        title={f.title}
                        className="block truncate text-sm font-medium text-fg hover:text-accent"
                      >
                        {f.title}
                      </Link>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                        <SeverityBadge severity={f.severity} />
                        <StatusBadge status={f.result_status} />
                        <span>{f.server_name}</span>
                        <span>·</span>
                        <span>{f.times_seen > 1 ? `seen ${f.times_seen}×` : "new"}</span>
                        <span>·</span>
                        <span>{formatRelative(f.first_seen_at)}</span>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card>
            <CardHeader
              title="Scan scope by server"
              subtitle={`Scope recorded for ${serverItems.length} registered server${serverItems.length === 1 ? "" : "s"}`}
              actions={
                <button type="button" onClick={() => navigate("/servers")} className="text-xs font-medium text-accent hover:underline">
                  All servers
                </button>
              }
            />
            {serverItems.length === 0 ? (
              <EmptyState icon="servers" title="No servers registered" />
            ) : (
              <ul className="divide-y divide-border/60">
                {serverItems.slice(0, 8).map((s) => (
                  <li key={s.id} className="flex items-center justify-between gap-2 px-4 py-2.5">
                    <div className="min-w-0">
                      <Link to={`/servers/${s.id}`} className="block truncate text-sm font-medium text-fg hover:text-accent">
                        {s.name}
                      </Link>
                      <div className="mt-0.5 text-[11px] text-muted">{s.hostname ?? "local"}</div>
                    </div>
                    {s.scan_scope ? <ScopeBadge scope={s.scan_scope} label={scanScopeLabel(s.scan_scope)} /> : <span className="text-[11px] text-muted">not scanned</span>}
                  </li>
                ))}
              </ul>
            )}
            {serverItems.length > 8 && (
              <div className="border-t border-border px-4 py-2.5 text-[11px] text-muted">
                Showing 8 of {serverItems.length} — see all under Servers.
              </div>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}
