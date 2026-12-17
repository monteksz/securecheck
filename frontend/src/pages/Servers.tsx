import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useCreateServer, useDeleteServer, useServers, useStartAudit, useTestServer } from "../lib/queries";
import { CONNECTION_STATUS_LABELS, formatRelative, scanScopeLabel } from "../lib/format";
import type { Server } from "../lib/types";
import { PageHeader } from "../components/layout";
import { ConnectionBadge, ScopeBadge, Tag } from "../components/badges";
import { Modal } from "../components/dialog";
import { useToast } from "../components/toast";
import { Alert, Button, Card, Checkbox, EmptyState, ErrorState, Field, Input, Select, Spinner, Table, Td, Textarea, Th } from "../components/ui";

type CredentialKind = "ssh_password" | "ssh_private_key";

export default function ServersPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [query, setQuery] = useState("");
  const [debounced, setDebounced] = useState("");
  const [addOpen, setAddOpen] = useState(searchParams.get("add") === "1");
  const [deleteTarget, setDeleteTarget] = useState<Server | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(query.trim()), 300);
    return () => window.clearTimeout(t);
  }, [query]);

  const servers = useServers({ limit: 200, search: debounced || undefined });
  const del = useDeleteServer();
  const test = useTestServer();
  const startAudit = useStartAudit();

  const closeAdd = () => {
    setAddOpen(false);
    if (searchParams.get("add")) {
      const next = new URLSearchParams(searchParams);
      next.delete("add");
      setSearchParams(next, { replace: true });
    }
  };

  const onTest = async (s: Server) => {
    try {
      const res = await test.mutateAsync({ id: s.id, mode: "probe" });
      if (s.kind === "local") {
        toast.push("success", "Local target ready", `${s.name}: scan scope ${scanScopeLabel(res.scan_scope)}`);
      } else if (res.match) {
        toast.push("success", "Host key verified", `${s.name}: ${res.presented_fingerprint ?? ""}`);
      } else {
        toast.push("info", res.requires_pin ? "Host key not pinned" : "Host key differs", res.message);
        navigate(`/servers/${s.id}`);
      }
    } catch (err) {
      toast.push("error", "Connection test failed", errorMessage(err));
    }
  };

  const onAudit = async (s: Server) => {
    try {
      const audit = await startAudit.mutateAsync({ serverId: s.id });
      navigate(`/audits/${audit.id}`);
    } catch (err) {
      toast.push("error", "Could not start audit", errorMessage(err));
    }
  };

  const onDelete = async () => {
    if (!deleteTarget) return;
    try {
      await del.mutateAsync(deleteTarget.id);
      toast.push("success", "Server removed", `${deleteTarget.name} and its audits, findings and reports were deleted.`);
      setDeleteTarget(null);
    } catch (err) {
      toast.push("error", "Delete failed", errorMessage(err));
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Servers"
        description="Registered audit targets. Local targets inspect the worker host or container; remote targets are inspected over SSH with a pinned host key."
        actions={can("servers:write") ? <Button icon="plus" onClick={() => setAddOpen(true)}>Add server</Button> : undefined}
      />

      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
          <div className="relative min-w-[220px] flex-1">
            <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden>
                <circle cx="11" cy="11" r="8" />
                <line x1="21" y1="21" x2="16.65" y2="16.65" />
              </svg>
            </span>
            <Input
              className="pl-9"
              placeholder="Search by name or hostname"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Search servers"
            />
          </div>
        </div>

        {servers.isPending ? (
          <Spinner label="Loading servers" />
        ) : servers.isError ? (
          <ErrorState error={servers.error} onRetry={() => servers.refetch()} />
        ) : !servers.data || servers.data.items.length === 0 ? (
          <EmptyState
            icon="servers"
            title={debounced ? "No servers match your search" : "No servers registered yet"}
            description={debounced ? "Try a different name or hostname." : "Add a local target or a remote Linux host to start auditing."}
            action={can("servers:write") ? <Button size="sm" icon="plus" onClick={() => setAddOpen(true)}>Add server</Button> : undefined}
          />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Server</Th>
                <Th>Kind</Th>
                <Th>Connection</Th>
                <Th>Last scan scope</Th>
                <Th>Last test</Th>
                <Th className="text-right">Actions</Th>
              </tr>
            </thead>
            <tbody>
              {servers.data.items.map((s) => (
                <tr key={s.id} className="hover:bg-raised/40">
                  <Td>
                    <Link to={`/servers/${s.id}`} className="font-medium text-fg hover:text-accent">
                      {s.name}
                    </Link>
                    <div className="mt-0.5 text-xs text-muted">
                      {s.kind === "local" ? "worker host target" : `${s.ssh_username}@${s.hostname}:${s.port}`}
                    </div>
                  </Td>
                  <Td>
                    <Tag>{s.kind}</Tag>
                  </Td>
                  <Td>
                    <ConnectionBadge status={s.connection_status} label={CONNECTION_STATUS_LABELS[s.connection_status] ?? s.connection_status} />
                    {s.last_connection_error && <div className="mt-1 max-w-[220px] truncate text-[11px] text-rose-600 dark:text-rose-400">{s.last_connection_error}</div>}
                  </Td>
                  <Td>
                    {s.scan_scope ? <ScopeBadge scope={s.scan_scope} label={scanScopeLabel(s.scan_scope)} /> : <span className="text-xs text-muted">—</span>}
                  </Td>
                  <Td className="whitespace-nowrap text-xs text-muted">{formatRelative(s.last_connection_test_at)}</Td>
                  <Td>
                    <div className="flex flex-wrap justify-end gap-1.5">
                      {can("servers:test") && (
                        <Button variant="outline" size="sm" icon="key" onClick={() => onTest(s)} loading={test.isPending && test.variables?.id === s.id}>
                          Test
                        </Button>
                      )}
                      {can("audits:create") && (
                        <Button variant="outline" size="sm" icon="audit" onClick={() => onAudit(s)} loading={startAudit.isPending && startAudit.variables?.serverId === s.id}>
                          Audit
                        </Button>
                      )}
                      {can("servers:delete") && (
                        <Button variant="ghost" size="sm" icon="trash" aria-label={`Delete ${s.name}`} onClick={() => setDeleteTarget(s)} />
                      )}
                    </div>
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>

      <AddServerModal open={addOpen} onClose={closeAdd} />

      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Remove server"
        description="This deletes the server, its stored credential, pinned host keys, audits, findings and reports."
        footer={
          <>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>Cancel</Button>
            <Button variant="danger" icon="trash" loading={del.isPending} onClick={onDelete}>Remove server</Button>
          </>
        }
      >
        <p className="text-sm text-fg">
          Remove <span className="font-semibold">{deleteTarget?.name}</span>? This cannot be undone.
        </p>
      </Modal>
    </div>
  );
}

function AddServerModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const navigate = useNavigate();
  const toast = useToast();
  const create = useCreateServer();
  const [kind, setKind] = useState<"local" | "remote">("local");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [hostname, setHostname] = useState("");
  const [port, setPort] = useState("22");
  const [username, setUsername] = useState("audit");
  const [credKind, setCredKind] = useState<CredentialKind>("ssh_password");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [ownership, setOwnership] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setError(null);
    }
  }, [open]);

  const reset = () => {
    setName("");
    setDescription("");
    setHostname("");
    setPort("22");
    setUsername("audit");
    setCredKind("ssh_password");
    setPassword("");
    setPrivateKey("");
    setPassphrase("");
    setOwnership(false);
  };

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const payload: Record<string, unknown> = {
      name: name.trim(),
      description: description.trim(),
      kind,
      ownership_confirmed: ownership,
    };
    if (kind === "remote") {
      payload.hostname = hostname.trim();
      payload.port = Number(port);
      payload.ssh_username = username.trim();
      payload.credential =
        credKind === "ssh_password"
          ? { kind: "ssh_password", password }
          : { kind: "ssh_private_key", private_key: privateKey, passphrase: passphrase || null };
    }
    try {
      const server = await create.mutateAsync(payload);
      toast.push("success", "Server registered", kind === "remote" ? "Probe and pin the SSH host key from the server page." : "Run a test to confirm the scan scope.");
      reset();
      onClose();
      navigate(`/servers/${server.id}`);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Add server"
      description="Register a target you own or are explicitly authorized to audit."
      size="lg"
    >
      <form onSubmit={onSubmit} className="space-y-4" noValidate>
        {error && <Alert tone="danger" title="Could not register server">{error}</Alert>}

        <div className="grid grid-cols-2 gap-2" role="tablist" aria-label="Server kind">
          {(["local", "remote"] as const).map((k) => (
            <button
              key={k}
              type="button"
              role="tab"
              aria-selected={kind === k}
              onClick={() => setKind(k)}
              className={
                kind === k
                  ? "rounded-lg border border-accent bg-accent/10 px-3 py-2 text-left text-sm font-medium text-accent"
                  : "rounded-lg border border-border bg-surface px-3 py-2 text-left text-sm text-fg/80 hover:bg-raised"
              }
            >
              {k === "local" ? "Local target" : "Remote Linux (SSH)"}
              <span className="mt-0.5 block text-[11px] font-normal text-muted">
                {k === "local" ? "The host/container where the worker runs" : "Reached over SSH with a pinned host key"}
              </span>
            </button>
          ))}
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Name" htmlFor="server-name">
            <Input id="server-name" required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="web-01" />
          </Field>
          <Field label="Description" htmlFor="server-desc">
            <Input id="server-desc" maxLength={500} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="optional" />
          </Field>
        </div>

        {kind === "remote" && (
          <>
            <div className="grid gap-3 sm:grid-cols-[1fr_100px_140px]">
              <Field label="Hostname or IP" htmlFor="server-host" hint="DNS name or IP literal — no scheme, path or port">
                <Input id="server-host" required value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="203.0.113.10" />
              </Field>
              <Field label="Port" htmlFor="server-port">
                <Input id="server-port" type="number" min={1} max={65535} required value={port} onChange={(e) => setPort(e.target.value)} />
              </Field>
              <Field label="SSH user" htmlFor="server-user">
                <Input id="server-user" required value={username} onChange={(e) => setUsername(e.target.value)} placeholder="audit" />
              </Field>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Credential type">
                <Select value={credKind} onChange={(e) => setCredKind(e.target.value as CredentialKind)} aria-label="Credential type">
                  <option value="ssh_password">Password</option>
                  <option value="ssh_private_key">Private key</option>
                </Select>
              </Field>
              {credKind === "ssh_password" ? (
                <Field label="SSH password" htmlFor="server-pass" hint="Encrypted at rest; never returned by the API or written to logs.">
                  <Input id="server-pass" type="password" autoComplete="new-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
                </Field>
              ) : (
                <Field label="Key passphrase (if encrypted)" htmlFor="server-passphrase">
                  <Input id="server-passphrase" type="password" autoComplete="new-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} />
                </Field>
              )}
            </div>
            {credKind === "ssh_private_key" && (
              <Field label="Private key (PEM / OpenSSH)" htmlFor="server-key" hint="Stored encrypted with SECURECHECK_ENCRYPTION_KEY. Use a dedicated, least-privilege audit key.">
                <Textarea
                  id="server-key"
                  required
                  rows={6}
                  spellCheck={false}
                  autoComplete="off"
                  value={privateKey}
                  onChange={(e) => setPrivateKey(e.target.value)}
                  placeholder={"-----BEGIN OPENSSH PRIVATE KEY-----"}
                />
              </Field>
            )}
          </>
        )}

        <Checkbox
          checked={ownership}
          onChange={(e) => setOwnership(e.target.checked)}
          label="I own this system or have explicit administrative authorization to audit it. SecureCheck only inspects the target read-only."
        />

        <div className="flex justify-end gap-2 pt-1">
          <Button variant="outline" onClick={onClose}>Cancel</Button>
          <Button type="submit" icon="plus" loading={create.isPending} disabled={!ownership}>Register server</Button>
        </div>
      </form>
    </Modal>
  );
}
