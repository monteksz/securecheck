import { useState } from "react";
import { Link } from "react-router-dom";
import { apiDownload, errorMessage } from "../lib/api";
import { useAudits, useCompare, useCreateReport, useReports } from "../lib/queries";
import { formatBytes, formatDate, formatRelative, formatScore, shortSha, deltaText } from "../lib/format";
import { PageHeader } from "../components/layout";
import { SeverityBadge, StatusBadge, Tag } from "../components/badges";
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
  Field,
  Select,
  Spinner,
  Table,
  Td,
  Th,
} from "../components/ui";

const PAGE_SIZE = 20;

export default function ReportsPage() {
  const toast = useToast();
  const [offset, setOffset] = useState(0);
  const reports = useReports({ limit: PAGE_SIZE, offset });
  const completed = useAudits({ status: "completed", limit: 100 }, { refetchInterval: false });
  const createReport = useCreateReport();

  const [auditId, setAuditId] = useState("");
  const [format, setFormat] = useState<"json" | "pdf">("pdf");

  const [compareServer, setCompareServer] = useState("");
  const [cmpA, setCmpA] = useState("");
  const [cmpB, setCmpB] = useState("");
  const compare = useCompare(cmpA || undefined, cmpB || undefined);
  const serverAudits = (completed.data?.items ?? []).filter((a) => !compareServer || a.server_id === compareServer);
  const serversInAudits = Array.from(
    new Map((completed.data?.items ?? []).map((a) => [a.server_id, a.server_name || a.server_id])).entries(),
  );

  const saveBlob = async (url: string, fallback: string) => {
    const { blob, filename } = await apiDownload(url);
    const href = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = href;
    a.download = filename ?? fallback;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(href);
  };

  const onGenerate = async () => {
    if (!auditId) return;
    try {
      const rep = await createReport.mutateAsync({ audit_id: auditId, format });
      toast.push("success", "Report generated", `${format.toUpperCase()} · ${formatBytes(rep.size_bytes)}`);
      await saveBlob(rep.download_url, `securecheck-report-${auditId}.${format}`);
    } catch (err) {
      toast.push("error", "Report generation failed", errorMessage(err));
    }
  };

  const onDownload = async (url: string, name: string) => {
    try {
      await saveBlob(url, name);
    } catch (err) {
      toast.push("error", "Download failed", errorMessage(err));
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Reports"
        description="Export completed audits as JSON or PDF, review stored report metadata, and compare two audits of the same server."
      />

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Generate a report" subtitle="Completed audits only. Reports include score, coverage, evidence and limitations." />
          <CardContent className="space-y-3">
            <Field label="Completed audit" htmlFor="report-audit">
              <Select id="report-audit" value={auditId} onChange={(e) => setAuditId(e.target.value)}>
                <option value="">Select an audit…</option>
                {(completed.data?.items ?? []).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.server_name || "server"} · {a.id.slice(0, 8)} · score {formatScore(a.score)} · {formatRelative(a.finished_at)}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Format" htmlFor="report-format">
              <Select id="report-format" value={format} onChange={(e) => setFormat(e.target.value as "json" | "pdf")}>
                <option value="pdf">PDF</option>
                <option value="json">JSON</option>
              </Select>
            </Field>
            <Button icon="download" onClick={onGenerate} loading={createReport.isPending} disabled={!auditId}>
              Generate and download
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader title="Audit comparison" subtitle="Compare rule result changes between two completed audits of the same server." />
          <CardContent className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Server" htmlFor="cmp-server">
                <Select
                  id="cmp-server"
                  value={compareServer}
                  onChange={(e) => { setCompareServer(e.target.value); setCmpA(""); setCmpB(""); }}
                >
                  <option value="">All servers</option>
                  {serversInAudits.map(([id, name]) => (
                    <option key={id} value={id}>{name}</option>
                  ))}
                </Select>
              </Field>
              <Field label="Baseline audit" htmlFor="cmp-a">
                <Select id="cmp-a" value={cmpA} onChange={(e) => setCmpA(e.target.value)}>
                  <option value="">Select…</option>
                  {serverAudits.map((a) => (
                    <option key={a.id} value={a.id}>{a.id.slice(0, 8)} · {formatRelative(a.finished_at)}</option>
                  ))}
                </Select>
              </Field>
              <Field label="Compare with" htmlFor="cmp-b">
                <Select id="cmp-b" value={cmpB} onChange={(e) => setCmpB(e.target.value)}>
                  <option value="">Select…</option>
                  {serverAudits.filter((a) => a.id !== cmpA).map((a) => (
                    <option key={a.id} value={a.id}>{a.id.slice(0, 8)} · {formatRelative(a.finished_at)}</option>
                  ))}
                </Select>
              </Field>
            </div>
            {cmpA && cmpB && (
              <Link to={`/audits/${cmpA}`} className="text-xs font-medium text-accent hover:underline">
                Open detailed comparison on the audit page →
              </Link>
            )}
            {compare.isError && <Alert tone="danger" title="Comparison failed">{errorMessage(compare.error)}</Alert>}
            {compare.data && (
              <div className="space-y-2">
                <div className="flex flex-wrap gap-2 text-xs">
                  <Tag>score {formatScore(compare.data.before_score)} → {formatScore(compare.data.after_score)} ({deltaText(compare.data.before_score, compare.data.after_score)})</Tag>
                  {Object.entries(compare.data.counts).filter(([, v]) => v > 0).map(([k, v]) => (
                    <Tag key={k}>{k}: {v}</Tag>
                  ))}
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
                    {compare.data.entries.filter((e) => e.change !== "unchanged").slice(0, 12).map((e) => (
                      <tr key={e.rule_id}>
                        <Td className="text-xs"><span className="font-mono text-muted">{e.rule_id}</span> {e.title}</Td>
                        <Td><SeverityBadge severity={e.severity} /></Td>
                        <Td>{e.before ? <StatusBadge status={e.before} /> : "—"}</Td>
                        <Td>{e.after ? <StatusBadge status={e.after} /> : "—"}</Td>
                        <Td className="text-xs capitalize">{e.change}</Td>
                      </tr>
                    ))}
                    {compare.data.entries.every((e) => e.change === "unchanged") && (
                      <tr><Td colSpan={5} className="text-center text-xs text-muted">No rule results changed.</Td></tr>
                    )}
                  </tbody>
                </Table>
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader title="Report history" subtitle="Stored reports with their SHA-256 checksum" />
        {reports.isPending ? (
          <Spinner label="Loading reports" />
        ) : reports.isError ? (
          <ErrorState error={reports.error} onRetry={() => reports.refetch()} />
        ) : !reports.data || reports.data.items.length === 0 ? (
          <EmptyState icon="reports" title="No reports generated yet" description="Generate a report above from a completed audit." />
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th>Audit</Th>
                  <Th>Server</Th>
                  <Th>Format</Th>
                  <Th className="text-right">Size</Th>
                  <Th>SHA-256</Th>
                  <Th>Created</Th>
                  <Th className="text-right">Download</Th>
                </tr>
              </thead>
              <tbody>
                {reports.data.items.map((rep) => (
                  <tr key={rep.id}>
                    <Td>
                      <Link to={`/audits/${rep.audit_id}`} className="font-mono text-xs text-accent hover:underline">
                        {rep.audit_id.slice(0, 8)}
                      </Link>
                    </Td>
                    <Td className="text-xs">{String(rep.metadata.server_name ?? "—")}</Td>
                    <Td><Tag className="uppercase">{rep.format}</Tag></Td>
                    <Td className="text-right text-xs tabular-nums">{formatBytes(rep.size_bytes)}</Td>
                    <Td className="font-mono text-xs text-muted" title={rep.sha256}>{shortSha(rep.sha256)}</Td>
                    <Td className="whitespace-nowrap text-xs text-muted" title={formatDate(rep.created_at)}>{formatRelative(rep.created_at)}</Td>
                    <Td className="text-right">
                      <Button
                        variant="outline"
                        size="sm"
                        icon="download"
                        onClick={() => onDownload(rep.download_url, `securecheck-report-${rep.audit_id}-${rep.id}.${rep.format}`)}
                      >
                        Download
                      </Button>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination total={reports.data.total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
          </>
        )}
      </Card>
    </div>
  );
}
