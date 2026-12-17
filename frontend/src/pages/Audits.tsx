import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useAudits, useServers } from "../lib/queries";
import { AUDIT_STATUS_LABELS, categoryLabel, formatCoverage, formatRelative, formatScore, isActiveAudit, scanScopeLabel } from "../lib/format";
import { PageHeader } from "../components/layout";
import { AuditStatusBadge, ScopeBadge } from "../components/badges";
import { Pagination } from "../components/pagination";
import { Button, Card, EmptyState, ErrorState, ProgressBar, Select, Spinner, Table, Td, Th } from "../components/ui";

const PAGE_SIZE = 25;

export default function AuditsPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const serverId = searchParams.get("server_id") ?? "";
  const status = searchParams.get("status") ?? "";
  const [offset, setOffset] = useState(0);

  const servers = useServers({ limit: 200 });
  const audits = useAudits(
    { limit: PAGE_SIZE, offset, server_id: serverId || undefined, status: status || undefined },
    { refetchInterval: 3000 },
  );

  const updateFilter = (key: string, value: string) => {
    const next = new URLSearchParams(searchParams);
    if (value) next.set(key, value);
    else next.delete(key);
    setSearchParams(next, { replace: true });
    setOffset(0);
  };

  const items = audits.data?.items ?? [];
  const anyActive = items.some((a) => isActiveAudit(a.status));

  return (
    <div className="space-y-5">
      <PageHeader
        title="Security Audits"
        description="Audit jobs run by the worker. Each result is traceable to collector evidence; queued and running jobs refresh automatically."
        actions={
          <Link to="/servers" className="text-sm font-medium text-accent hover:underline">
            Start an audit from a server →
          </Link>
        }
      />

      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
          <div className="w-full sm:w-64">
            <Select value={serverId} onChange={(e) => updateFilter("server_id", e.target.value)} aria-label="Filter by server">
              <option value="">All servers</option>
              {(servers.data?.items ?? []).map((s) => (
                <option key={s.id} value={s.id}>{s.name}</option>
              ))}
            </Select>
          </div>
          <div className="w-full sm:w-44">
            <Select value={status} onChange={(e) => updateFilter("status", e.target.value)} aria-label="Filter by status">
              <option value="">All statuses</option>
              {Object.entries(AUDIT_STATUS_LABELS).map(([k, v]) => (
                <option key={k} value={k}>{v}</option>
              ))}
            </Select>
          </div>
          {(serverId || status) && (
            <Button variant="ghost" size="sm" onClick={() => { setSearchParams({}, { replace: true }); setOffset(0); }}>
              Clear filters
            </Button>
          )}
          {anyActive && (
            <span className="ml-auto flex items-center gap-1.5 text-xs text-sky-600 dark:text-sky-400">
              <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-current" aria-hidden />
              Live — refreshing while jobs are active
            </span>
          )}
        </div>

        {audits.isPending ? (
          <Spinner label="Loading audits" />
        ) : audits.isError ? (
          <ErrorState error={audits.error} onRetry={() => audits.refetch()} />
        ) : items.length === 0 ? (
          <EmptyState
            icon="audit"
            title={serverId || status ? "No audits match these filters" : "No audits yet"}
            description={serverId || status ? "Clear the filters or run a new audit." : "Open a server and choose Start audit."}
          />
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th>Server</Th>
                  <Th>Status</Th>
                  <Th>Categories</Th>
                  <Th className="min-w-[140px]">Progress</Th>
                  <Th className="text-right">Score</Th>
                  <Th className="text-right">Coverage</Th>
                  <Th>Scope</Th>
                  <Th>Created</Th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => (
                  <tr key={a.id} className="cursor-pointer hover:bg-raised/50" onClick={() => navigate(`/audits/${a.id}`)}>
                    <Td>
                      <div className="font-medium text-fg">{a.server_name || "—"}</div>
                      <div className="font-mono text-[11px] text-muted">{a.id.slice(0, 8)}</div>
                    </Td>
                    <Td><AuditStatusBadge status={a.status} /></Td>
                    <Td className="max-w-[200px] text-xs text-muted">{a.categories.map(categoryLabel).join(", ") || "all"}</Td>
                    <Td>
                      {isActiveAudit(a.status) ? (
                        <div>
                          <ProgressBar value={a.progress} />
                          <div className="mt-1 text-[11px] text-muted">{a.executed_rules} / {a.total_rules || "?"} rules</div>
                        </div>
                      ) : (
                        <span className="text-xs text-muted">{a.executed_rules}/{a.total_rules} rules</span>
                      )}
                    </Td>
                    <Td className="text-right tabular-nums">{formatScore(a.score)}</Td>
                    <Td className="text-right tabular-nums">{formatCoverage(a.coverage)}</Td>
                    <Td>{a.scan_scope ? <ScopeBadge scope={a.scan_scope} label={scanScopeLabel(a.scan_scope)} /> : <span className="text-xs text-muted">—</span>}</Td>
                    <Td className="whitespace-nowrap text-xs text-muted">{formatRelative(a.created_at)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination total={audits.data?.total ?? 0} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </div>
  );
}
