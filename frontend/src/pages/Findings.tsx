import { useEffect, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useFinding, useFindings, useServers } from "../lib/queries";
import {
  CATEGORIES,
  SEVERITY_ORDER,
  categoryLabel,
  formatDate,
  formatRelative,
} from "../lib/format";
import { PageHeader } from "../components/layout";
import { SeverityBadge, StatusBadge, Tag } from "../components/badges";
import { ResultDetail } from "../components/evidence";
import { Pagination } from "../components/pagination";
import {
  Button,
  Card,
  EmptyState,
  ErrorState,
  Input,
  Select,
  Spinner,
  Table,
  Td,
  Th,
} from "../components/ui";

const PAGE_SIZE = 25;

export default function FindingsPage() {
  const { id } = useParams<{ id: string }>();
  if (id) return <FindingDetailView id={id} />;
  return <FindingsList />;
}

function FilterBox({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted">{label}</div>
      {children}
    </div>
  );
}

function FindingsList() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [offset, setOffset] = useState(0);
  const [searchInput, setSearchInput] = useState(searchParams.get("q") ?? "");

  const severity = searchParams.get("severity") ?? "";
  const category = searchParams.get("category") ?? "";
  const serverId = searchParams.get("server_id") ?? "";
  const status = searchParams.get("status") ?? "open";
  const q = searchParams.get("q") ?? "";

  const servers = useServers({ limit: 200 });
  const findings = useFindings({
    limit: PAGE_SIZE,
    offset,
    severity: severity || undefined,
    category: category || undefined,
    server_id: serverId || undefined,
    status: status === "all" ? undefined : status,
    q: q || undefined,
  });

  useEffect(() => {
    const t = window.setTimeout(() => {
      if ((searchParams.get("q") ?? "") === searchInput.trim()) return;
      const next = new URLSearchParams(searchParams);
      if (searchInput.trim()) next.set("q", searchInput.trim());
      else next.delete("q");
      setSearchParams(next, { replace: true });
      setOffset(0);
    }, 350);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchInput]);

  const update = (key: string, value: string) => {
    const next = new URLSearchParams(searchParams);
    if (value) next.set(key, value);
    else next.delete(key);
    setSearchParams(next, { replace: true });
    setOffset(0);
  };

  const hasFilters = Boolean(severity || category || serverId || q || status !== "open");

  return (
    <div className="space-y-5">
      <PageHeader
        title="Findings"
        description="Persistent findings per server and rule. FAIL, UNKNOWN and ERROR results open or refresh a finding; a later PASS resolves it."
      />

      <Card>
        <div className="grid gap-3 border-b border-border px-4 py-3 sm:grid-cols-2 lg:grid-cols-5">
          <FilterBox label="Search">
            <Input
              aria-label="Search findings"
              placeholder="Title, rule, evidence"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
            />
          </FilterBox>
          <FilterBox label="Severity">
            <Select
              aria-label="Filter by severity"
              className="capitalize"
              value={severity}
              onChange={(e) => update("severity", e.target.value)}
            >
              <option value="">All severities</option>
              {SEVERITY_ORDER.map((s) => (
                <option key={s} value={s}>{s}</option>
              ))}
            </Select>
          </FilterBox>
          <FilterBox label="Category">
            <Select aria-label="Filter by category" value={category} onChange={(e) => update("category", e.target.value)}>
              <option value="">All categories</option>
              {CATEGORIES.map((c) => (
                <option key={c.id} value={c.id}>{c.label}</option>
              ))}
            </Select>
          </FilterBox>
          <FilterBox label="Server">
            <Select aria-label="Filter by server" value={serverId} onChange={(e) => update("server_id", e.target.value)}>
              <option value="">All servers</option>
              {(servers.data?.items ?? []).map((s) => (
                <option key={s.id} value={s.id}>{s.name}</option>
              ))}
            </Select>
          </FilterBox>
          <FilterBox label="Status">
            <Select aria-label="Filter by finding status" value={status} onChange={(e) => update("status", e.target.value)}>
              <option value="open">Open</option>
              <option value="resolved">Resolved</option>
              <option value="all">Open + resolved</option>
            </Select>
          </FilterBox>
        </div>
        {hasFilters && (
          <div className="border-b border-border px-4 py-2">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setSearchInput("");
                setSearchParams({}, { replace: true });
                setOffset(0);
              }}
            >
              Clear filters
            </Button>
          </div>
        )}

        {findings.isPending ? (
          <Spinner label="Loading findings" />
        ) : findings.isError ? (
          <ErrorState error={findings.error} onRetry={() => findings.refetch()} />
        ) : !findings.data || findings.data.items.length === 0 ? (
          <EmptyState
            icon="check"
            title={hasFilters ? "No findings match these filters" : status === "open" ? "No open findings" : "No findings recorded"}
            description={
              hasFilters
                ? "Try clearing filters or widening the status to open + resolved."
                : "Run an audit on a server; FAIL, UNKNOWN and ERROR results appear here."
            }
          />
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th>Severity</Th>
                  <Th>Finding</Th>
                  <Th>Server</Th>
                  <Th>Result</Th>
                  <Th>Status</Th>
                  <Th className="text-right">Count</Th>
                  <Th>First seen</Th>
                  <Th>Last seen</Th>
                </tr>
              </thead>
              <tbody>
                {findings.data.items.map((f) => (
                  <tr key={f.id} className="cursor-pointer hover:bg-raised/50" onClick={() => navigate(`/findings/${f.id}`)}>
                    <Td><SeverityBadge severity={f.severity} /></Td>
                    <Td>
                      <div className="text-sm font-medium text-fg">{f.title}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                        <span className="font-mono">{f.rule_id}</span>
                        <span>·</span>
                        <span>{categoryLabel(f.category)}</span>
                      </div>
                    </Td>
                    <Td className="text-xs">{f.server_name}</Td>
                    <Td><StatusBadge status={f.result_status} /></Td>
                    <Td>
                      <Tag className={`capitalize ${f.status === "open" ? "border-amber-500/40 text-amber-700 dark:text-amber-300" : "border-emerald-500/40 text-emerald-700 dark:text-emerald-300"}`}>
                        {f.status}
                      </Tag>
                    </Td>
                    <Td className="text-right text-xs tabular-nums text-muted">{f.times_seen}×</Td>
                    <Td className="whitespace-nowrap text-xs text-muted" title={formatDate(f.first_seen_at)}>{formatRelative(f.first_seen_at)}</Td>
                    <Td className="whitespace-nowrap text-xs text-muted" title={formatDate(f.last_seen_at)}>{formatRelative(f.last_seen_at)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination total={findings.data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </div>
  );
}

function FindingDetailView({ id }: { id: string }) {
  const finding = useFinding(id);

  if (finding.isPending) return <Spinner label="Loading finding" />;
  if (finding.isError || !finding.data) {
    return (
      <div className="space-y-4">
        <ErrorState error={finding.error ?? new Error("Finding not found")} onRetry={() => finding.refetch()} />
        <Link to="/findings" className="text-sm text-accent hover:underline">Back to findings</Link>
      </div>
    );
  }
  const f = finding.data;

  return (
    <div className="space-y-5">
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            {f.title}
            <SeverityBadge severity={f.severity} />
            <Tag className={f.status === "open" ? "border-amber-500/40 text-amber-700 dark:text-amber-300" : "border-emerald-500/40 text-emerald-700 dark:text-emerald-300"}>
              {f.status}
            </Tag>
          </span>
        }
        description={
          <>
            <span className="font-mono">{f.rule_id}</span> · {categoryLabel(f.category)} ·{" "}
            <Link to={`/servers/${f.server_id}`} className="font-medium text-accent hover:underline">{f.server_name}</Link>
          </>
        }
      />

      <Link to="/findings" className="inline-flex items-center gap-1 text-xs text-muted hover:text-accent">
        <span aria-hidden>←</span> All findings
      </Link>

      <Card>
        <div className="grid gap-4 border-b border-border px-5 py-4 sm:grid-cols-4">
          {[
            ["Result status", <StatusBadge key="s" status={f.result_status} />],
            ["First seen", formatDate(f.first_seen_at)],
            ["Last seen", formatDate(f.last_seen_at)],
            ["Times seen", `${f.times_seen}×`],
          ].map(([label, value]) => (
            <div key={String(label)}>
              <div className="text-[11px] font-semibold uppercase tracking-wide text-muted">{label}</div>
              <div className="mt-1 text-sm text-fg">{value}</div>
            </div>
          ))}
        </div>
        <div className="p-5">
          <ResultDetail
            data={{
              rule_id: f.rule_id,
              title: f.title,
              status: f.result_status,
              severity: f.severity,
              description: f.description,
              expected: f.expected,
              actual: f.actual,
              recommendation: f.recommendation,
              evidence: f.evidence,
              error: null,
            }}
          />
        </div>
        {f.audit_id && (
          <div className="border-t border-border px-5 py-3 text-xs text-muted">
            Latest evidence from audit{" "}
            <Link to={`/audits/${f.audit_id}`} className="font-mono text-accent hover:underline">
              {f.audit_id.slice(0, 8)}
            </Link>
            {f.resolved_at && <> · resolved {formatDate(f.resolved_at)}</>}
          </div>
        )}
      </Card>
    </div>
  );
}
