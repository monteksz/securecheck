import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { errorCode, errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import {
  useDeleteServer,
  usePinHostKey,
  useRemoveHostKey,
  useServer,
  useStartAudit,
  useTestServer,
} from "../lib/queries";
import {
  CATEGORIES,
  CONNECTION_STATUS_LABELS,
  SEVERITY_ORDER,
  formatDate,
  formatRelative,
  formatScore,
  formatCoverage,
  scanScopeLabel,
} from "../lib/format";
import type { ConnectionTestResponse } from "../lib/types";
import { PageHeader } from "../components/layout";
import { AuditStatusBadge, ConnectionBadge, ScopeBadge, Tag } from "../components/badges";
import { useToast } from "../components/toast";
import {
  Alert,
  Button,
  Card,
  CardContent,
  CardHeader,
  Checkbox,
  EmptyState,
  ErrorState,
  Spinner,
  Table,
  Td,
  Th,
} from "../components/ui";

export default function ServerDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const toast = useToast();
  const { can } = useAuth();
  const server = useServer(id);
  const test = useTestServer();
  const pin = usePinHostKey();
  const removeKey = useRemoveHostKey();
  const startAudit = useStartAudit();
  const deleteServer = useDeleteServer();

  const [probe, setProbe] = useState<ConnectionTestResponse | null>(null);
  const [authInfo, setAuthInfo] = useState<ConnectionTestResponse | null>(null);
  const [actionError, setActionError] = useState<{ code: string; message: string } | null>(null);
  const [confirmFingerprint, setConfirmFingerprint] = useState(false);
  const [categories, setCategories] = useState<string[]>(CATEGORIES.map((c) => c.id));
  const [confirmDelete, setConfirmDelete] = useState(false);

  if (server.isPending) return <Spinner label="Loading server" />;
  if (server.isError || !server.data) {
    return (
      <div className="space-y-4">
        <ErrorState error={server.error ?? new Error("Server not found")} onRetry={() => server.refetch()} />
        <Link to="/servers" className="text-sm text-accent hover:underline">Back to servers</Link>
      </div>
    );
  }
  const s = server.data;
  const isRemote = s.kind === "remote";
  const findingsTotal = Object.values(s.finding_counts).reduce((a, b) => a + b, 0);

  const toggleCategory = (cat: string) => {
    setCategories((prev) => (prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]));
  };

  const runProbe = async () => {
    setActionError(null);
    setAuthInfo(null);
    setConfirmFingerprint(false);
    try {
      const res = await test.mutateAsync({ id: s.id, mode: "probe" });
      setProbe(res);
      if (res.mode === "local") {
        toast.push("success", "Local target checked", `Scan scope: ${scanScopeLabel(res.scan_scope)}`);
      }
      await server.refetch();
    } catch (err) {
      setProbe(null);
      setActionError({ code: errorCode(err), message: errorMessage(err) });
    }
  };

  const runAuth = async () => {
    setActionError(null);
    setAuthInfo(null);
    try {
      const res = await test.mutateAsync({ id: s.id, mode: "auth" });
      setAuthInfo(res);
      toast.push("success", "SSH authentication succeeded", res.os_pretty ?? undefined);
      await server.refetch();
    } catch (err) {
      setActionError({ code: errorCode(err), message: errorMessage(err) });
      await server.refetch();
    }
  };

  const onPin = async () => {
    if (!probe?.presented_fingerprint) return;
    setActionError(null);
    try {
      await pin.mutateAsync({ id: s.id, fingerprint: probe.presented_fingerprint });
      setProbe({ ...probe, pinned: true, match: true, requires_pin: false });
      setConfirmFingerprint(false);
      toast.push("success", "Host key pinned", probe.presented_fingerprint);
      await server.refetch();
    } catch (err) {
      setActionError({ code: errorCode(err), message: errorMessage(err) });
    }
  };

  const onRemoveKey = async () => {
    setActionError(null);
    try {
      await removeKey.mutateAsync(s.id);
      setProbe(null);
      toast.push("success", "Pinned host key removed", "Probe again and verify the fingerprint before pinning.");
      await server.refetch();
    } catch (err) {
      setActionError({ code: errorCode(err), message: errorMessage(err) });
    }
  };

  const onAudit = async () => {
    setActionError(null);
    try {
      const audit = await startAudit.mutateAsync({
        serverId: s.id,
        categories: categories.length === CATEGORIES.length || categories.length === 0 ? undefined : categories,
      });
      navigate(`/audits/${audit.id}`);
    } catch (err) {
      setActionError({ code: errorCode(err), message: errorMessage(err) });
    }
  };

  const onDelete = async () => {
    try {
      await deleteServer.mutateAsync(s.id);
      toast.push("success", "Server removed", s.name);
      navigate("/servers");
    } catch (err) {
      setActionError({ code: errorCode(err), message: errorMessage(err) });
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title={
          <span className="flex flex-wrap items-center gap-2">
            {s.name}
            <Tag>{s.kind}</Tag>
            <ConnectionBadge status={s.connection_status} label={CONNECTION_STATUS_LABELS[s.connection_status] ?? s.connection_status} />
          </span>
        }
        description={s.description || (isRemote ? `${s.ssh_username}@${s.hostname}:${s.port}` : "Local target inspected by the worker")}
        actions={
          <>
            <Button variant="ghost" icon="refresh" onClick={() => server.refetch()} aria-label="Refresh server">Refresh</Button>
            {can("servers:test") && (
              <Button variant="outline" icon="key" onClick={runProbe} loading={test.isPending && test.variables?.mode === "probe"}>
                {isRemote ? "Probe host key" : "Test local target"}
              </Button>
            )}
          </>
        }
      />

      <Link to="/servers" className="inline-flex items-center gap-1 text-xs text-muted hover:text-accent">
        <span aria-hidden>←</span> All servers
      </Link>

      {actionError && (
        <Alert tone="danger" title={actionError.code.replace(/_/g, " ")}>
          {actionError.message}
        </Alert>
      )}
      {authInfo?.ok && (
        <Alert tone="success" title="SSH authentication succeeded">
          {authInfo.os_pretty ?? "Target reachable"} · kernel {authInfo.kernel ?? "unknown"} · scope{" "}
          {scanScopeLabel(authInfo.scan_scope)}
        </Alert>
      )}
      {s.scan_scope === "container" && (
        <Alert tone="warning" title="This target is scanned inside the worker container">
          Results describe the container's filesystem, packages and services — not the physical host. Use
          <span className="font-mono"> SECURECHECK_LOCAL_SCAN_MODE=host </span> (bare metal/systemd deployment) or the
          host-filesystem compose overlay to audit the host.
        </Alert>
      )}

      <div className="grid gap-5 lg:grid-cols-3">
        <div className="space-y-5 lg:col-span-2">
          {isRemote ? (
            <Card>
              <CardHeader
                title="SSH host key"
                subtitle="The server's fingerprint must match a key you pinned after verifying it out-of-band."
                actions={
                  s.host_keys.length > 0 ? (
                    <Button variant="ghost" size="sm" icon="key" onClick={runProbe} loading={test.isPending && test.variables?.mode === "probe"}>
                      Probe host key
                    </Button>
                  ) : undefined
                }
              />
              <CardContent className="space-y-4">
                {s.host_keys.length === 0 ? (
                  <p className="text-sm text-muted">
                    No host key is pinned yet. Probe the server to see the key it presents, compare the fingerprint with
                    the host's own key (<span className="font-mono text-xs">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</span>),
                    then pin it.
                  </p>
                ) : (
                  <Table>
                    <thead>
                      <tr>
                        <Th>Fingerprint (SHA-256)</Th>
                        <Th>Type</Th>
                        <Th>Pinned</Th>
                        <Th />
                      </tr>
                    </thead>
                    <tbody>
                      {s.host_keys.map((k) => (
                        <tr key={k.id}>
                          <Td className="whitespace-nowrap font-mono text-xs">{k.fingerprint}</Td>
                          <Td className="whitespace-nowrap text-xs text-muted">{k.key_type}</Td>
                          <Td className="whitespace-nowrap text-xs text-muted">{formatDate(k.pinned_at)}</Td>
                          <Td className="text-right">
                            {can("servers:write") && (
                              <Button variant="ghost" size="sm" icon="trash" onClick={onRemoveKey} loading={removeKey.isPending} aria-label="Remove pinned host key" />
                            )}
                          </Td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                )}

                {probe && probe.mode === "probe" && (
                  <div className="rounded-lg border border-border bg-raised/60 p-4">
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-muted">Presented by server (unauthenticated probe)</h3>
                    <p className="mt-1.5 break-all font-mono text-sm text-fg">{probe.presented_fingerprint}</p>
                    <p className="mt-1 text-xs text-muted">
                      key type <span className="font-mono">{probe.presented_key_type}</span> · {probe.message}
                    </p>
                    {probe.pinned && !probe.match && (
                      <Alert tone="danger" title="Host key mismatch">
                        The presented key does not match the pinned key. This can mean the host was rebuilt or that
                        traffic is being intercepted. SecureCheck will not connect or replace the key automatically.
                        Remove the pinned key only if you have independently confirmed the new fingerprint.
                      </Alert>
                    )}
                    {probe.requires_pin && can("servers:write") && (
                      <div className="mt-3 space-y-3">
                        <Checkbox
                          checked={confirmFingerprint}
                          onChange={(e) => setConfirmFingerprint(e.target.checked)}
                          label="I compared this fingerprint with the target's own host key and confirm it is the expected key."
                        />
                        <Button icon="lock" onClick={onPin} loading={pin.isPending} disabled={!confirmFingerprint}>
                          Pin this fingerprint
                        </Button>
                      </div>
                    )}
                    {probe.match && (
                      <Alert tone="success" title="Host key matches the pinned key">
                        Authentication can now be tested.
                      </Alert>
                    )}
                  </div>
                )}

                {can("servers:test") && (
                  <div className="flex flex-wrap items-center gap-2 border-t border-border pt-4">
                    <Button variant="outline" icon="key" onClick={runAuth} loading={test.isPending && test.variables?.mode === "auth"}>
                      Test authentication
                    </Button>
                    <span className="text-xs text-muted">
                      Connects with the stored credential; the host key is verified before any credential is sent.
                    </span>
                  </div>
                )}
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardHeader title="Local scan scope" subtitle="What the worker will actually inspect" />
              <CardContent className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <ScopeBadge scope={s.scan_scope} label={scanScopeLabel(s.scan_scope)} />
                  <span className="text-xs text-muted">
                    {s.scan_scope === "container"
                      ? "Worker container — not the physical host"
                      : s.scan_scope === "host"
                        ? "The host the worker runs on"
                        : s.scan_scope === "host-filesystem"
                          ? "Host filesystem mounted read-only; command-based checks unavailable"
                          : "Run a test to record the scan scope"}
                  </span>
                </div>
                {probe?.ok && probe.mode === "local" && (
                  <div className="rounded-lg border border-border bg-raised/60 p-3 text-xs leading-5 text-muted">
                    <div className="font-medium text-fg">{probe.os_pretty ?? "Unknown OS"} · kernel {probe.kernel ?? "?"}</div>
                    {probe.notes.map((n, i) => (
                      <p key={i} className="mt-1">{n}</p>
                    ))}
                  </div>
                )}
                <p className="text-xs leading-5 text-muted">
                  The scope is recorded on every audit and report so a container scan is never presented as a host scan.
                </p>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader
              title="Recent audits"
              subtitle="Most recent 10 audit jobs for this server"
              actions={
                <Link to={`/audits?server_id=${s.id}`} className="text-xs font-medium text-accent hover:underline">
                  View all
                </Link>
              }
            />
            {s.recent_audits.length === 0 ? (
              <EmptyState icon="audit" title="No audits yet" description="Use Start audit above to run the ruleset." />
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Started</Th>
                    <Th>Status</Th>
                    <Th className="text-right">Score</Th>
                    <Th className="text-right">Coverage</Th>
                    <Th>Finished</Th>
                  </tr>
                </thead>
                <tbody>
                  {s.recent_audits.map((a) => (
                    <tr key={a.id} className="cursor-pointer hover:bg-raised/50" onClick={() => navigate(`/audits/${a.id}`)}>
                      <Td className="text-xs text-muted">{formatRelative(a.created_at)}</Td>
                      <Td><AuditStatusBadge status={a.status} /></Td>
                      <Td className="text-right tabular-nums">{formatScore(a.score)}</Td>
                      <Td className="text-right tabular-nums">{formatCoverage(a.coverage)}</Td>
                      <Td className="text-xs text-muted">{formatRelative(a.finished_at)}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        </div>

        <div className="space-y-5">
          <Card>
            <CardHeader title="Run an audit" subtitle="Choose rule categories to execute" />
            <CardContent className="space-y-3">
              <div className="space-y-2">
                {CATEGORIES.map((c) => (
                  <Checkbox
                    key={c.id}
                    checked={categories.includes(c.id)}
                    onChange={() => toggleCategory(c.id)}
                    label={
                      <span className="flex items-center justify-between gap-2">
                        <span>{c.label}</span>
                        <span className="font-mono text-[10px] text-muted">{c.id}</span>
                      </span>
                    }
                  />
                ))}
              </div>
              <div className="flex items-center justify-between text-[11px] text-muted">
                <button type="button" className="text-accent hover:underline" onClick={() => setCategories(CATEGORIES.map((c) => c.id))}>
                  Select all
                </button>
                <button type="button" className="text-accent hover:underline" onClick={() => setCategories([])}>
                  Clear
                </button>
              </div>
              <Button icon="audit" className="w-full" onClick={onAudit} loading={startAudit.isPending} disabled={!can("audits:create")}>
                Start audit
              </Button>
              {!can("audits:create") && <p className="text-[11px] text-muted">Your role cannot start audits.</p>}
              <p className="text-[11px] leading-5 text-muted">
                Audits are read-only and run in the worker.{categories.length === 0 ? " With none selected the full ruleset runs." : ` ${categories.length} categor${categories.length === 1 ? "y" : "ies"} selected.`}
              </p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader title="Open findings" subtitle={`${findingsTotal} open for this server`} />
            <CardContent>
              {findingsTotal === 0 ? (
                <p className="text-xs text-muted">No open findings.</p>
              ) : (
                <div className="flex flex-wrap gap-1.5">
                  {SEVERITY_ORDER.filter((sev) => (s.finding_counts[sev] ?? 0) > 0).map((sev) => (
                    <Link
                      key={sev}
                      to={`/findings?server_id=${s.id}&severity=${sev}&status=open`}
                      className="rounded-md border border-border bg-raised px-2 py-1 text-xs text-fg hover:border-accent"
                    >
                      <span className="capitalize">{sev}</span>: <span className="font-semibold tabular-nums">{s.finding_counts[sev]}</span>
                    </Link>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader title="Server information" />
            <CardContent>
              <dl className="space-y-2 text-sm">
                {[
                  ["Kind", s.kind],
                  ["Target", isRemote ? `${s.ssh_username}@${s.hostname}:${s.port}` : `local worker target (${s.hostname ?? "this host"})`],
                  ["Operating system", s.os_info?.os_pretty ?? "unknown"],
                  ["Kernel", s.os_info?.kernel ?? "unknown"],
                  ["Hostname", s.os_info?.hostname ?? "unknown"],
                  ["Scan scope", scanScopeLabel(s.scan_scope)],
                  ["Credential stored", s.has_credential ? "yes (encrypted)" : "no"],
                  ["Host key pinned", isRemote ? (s.has_pinned_host_key ? "yes" : "no") : "n/a"],
                  ["Last connection test", s.last_connection_test_at ? formatDate(s.last_connection_test_at) : "never"],
                  ["Registered", formatDate(s.created_at)],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3">
                    <dt className="shrink-0 text-xs text-muted">{k}</dt>
                    <dd className="min-w-0 break-words text-right text-xs text-fg">{v}</dd>
                  </div>
                ))}
              </dl>
            </CardContent>
          </Card>

          {can("servers:delete") && (
            <Card>
              <CardHeader title="Danger zone" />
              <CardContent className="space-y-3">
                <p className="text-xs leading-5 text-muted">
                  Removing a server permanently deletes its stored credential, pinned host keys, audit history, findings
                  and reports.
                </p>
                {!confirmDelete ? (
                  <Button
                    variant="outline"
                    icon="trash"
                    className="border-rose-500/40 text-rose-600 hover:bg-rose-500/10 dark:text-rose-400"
                    onClick={() => setConfirmDelete(true)}
                  >
                    Remove server…
                  </Button>
                ) : (
                  <div className="space-y-2">
                    <p className="text-xs leading-5 text-rose-600 dark:text-rose-400">This cannot be undone.</p>
                    <div className="flex gap-2">
                      <Button variant="danger" icon="trash" onClick={onDelete} loading={deleteServer.isPending}>Confirm removal</Button>
                      <Button variant="ghost" onClick={() => setConfirmDelete(false)}>Cancel</Button>
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
