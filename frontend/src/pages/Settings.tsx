import { useState, type FormEvent } from "react";
import { errorMessage } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useAuditLogs, useCreateUser, useSettingsInfo, useUsers } from "../lib/queries";
import { formatDate, formatRelative } from "../lib/format";
import { PageHeader } from "../components/layout";
import { Tag } from "../components/badges";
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
  Input,
  Select,
  Spinner,
  Table,
  Td,
  Th,
} from "../components/ui";

export default function SettingsPage() {
  const { user, permissions, can } = useAuth();
  const settings = useSettingsInfo();
  const users = useUsers(can("users:manage"));
  const logs = useAuditLogs({ limit: 50 }, can("auditlog:read"));
  const createUser = useCreateUser();
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<"viewer" | "analyst" | "admin">("viewer");
  const [password, setPassword] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const onCreateUser = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    try {
      await createUser.mutateAsync({ email, password, display_name: displayName, role });
      toast.push("success", "User created", `${email} (${role})`);
      setEmail("");
      setDisplayName("");
      setPassword("");
      setRole("viewer");
    } catch (err) {
      setFormError(errorMessage(err));
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader
        title="Settings"
        description="Your account, this deployment's read-only configuration, and administrative tools available to your role."
      />

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Account" subtitle="Signed-in user and granted permissions" />
          <CardContent className="space-y-3">
            <dl className="space-y-2 text-sm">
              <div className="flex justify-between gap-3">
                <dt className="text-xs text-muted">Email</dt>
                <dd className="text-xs text-fg">{user?.email}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-xs text-muted">Display name</dt>
                <dd className="text-xs text-fg">{user?.display_name || "—"}</dd>
              </div>
              <div className="flex justify-between gap-3">
                <dt className="text-xs text-muted">Role</dt>
                <dd><Tag className="uppercase">{user?.role}</Tag></dd>
              </div>
            </dl>
            <div>
              <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Permissions</h3>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {permissions.map((p) => (
                  <span key={p} className="rounded border border-border bg-raised px-1.5 py-0.5 font-mono text-[11px] text-muted">{p}</span>
                ))}
              </div>
            </div>
            <p className="text-[11px] leading-5 text-muted">
              Sessions are opaque server-side tokens in an HttpOnly, SameSite=Lax cookie with a per-session CSRF token.
              Signing out revokes the session immediately.
            </p>
          </CardContent>
        </Card>

        <Card>
          <CardHeader title="Deployment configuration" subtitle="Read-only values reported by the API (no secrets)" />
          {settings.isPending ? (
            <Spinner label="Loading settings" />
          ) : settings.isError ? (
            <ErrorState error={settings.error} onRetry={() => settings.refetch()} />
          ) : settings.data ? (
            <CardContent>
              <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2">
                {[
                  ["Environment", settings.data.environment],
                  ["Local scan mode", settings.data.local_scan_mode],
                  ["Loopback targets allowed", settings.data.allow_loopback_targets ? "yes (testbed)" : "no"],
                  ["Private targets blocked", settings.data.block_private_targets ? "yes" : "no"],
                  ["Scanner version", settings.data.scanner_version],
                  ["Scanner schema version", String(settings.data.scanner_schema_version)],
                  ["Command timeout", `${settings.data.scanner_command_timeout}s`],
                  ["Connect timeout", `${settings.data.scanner_connect_timeout}s`],
                  ["Session lifetime", `${Math.round(settings.data.session_ttl_seconds / 3600)}h`],
                  ["Login rate limit", `${settings.data.login_max_attempts} / ${settings.data.login_window_seconds}s`],
                  ["API rate limit", `${settings.data.api_max_requests} / ${settings.data.api_window_seconds}s`],
                  ["Stale job threshold", `${settings.data.stale_job_seconds}s`],
                  ["Credential encryption", settings.data.encryption_configured ? "configured" : "NOT configured"],
                  ["Secure cookies", settings.data.cookie_secure ? "yes" : "no (HTTP development)"],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3 border-b border-border/50 pb-1.5">
                    <dt className="text-muted">{k}</dt>
                    <dd className="text-right font-medium text-fg">{v}</dd>
                  </div>
                ))}
              </dl>
              <div className="mt-3">
                <h3 className="text-[11px] font-semibold uppercase tracking-wide text-muted">Score weights</h3>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {Object.entries(settings.data.score_weights).map(([sev, w]) => (
                    <Tag key={sev} className="capitalize">{sev}: {w}</Tag>
                  ))}
                </div>
              </div>
            </CardContent>
          ) : null}
        </Card>
      </div>

      {can("users:manage") && (
        <Card>
          <CardHeader title="Users" subtitle="Administrator-only. New users default to the read-only role unless you choose otherwise." />
          <CardContent className="space-y-5">
            {formError && <Alert tone="danger" title="Could not create user">{formError}</Alert>}
            <form onSubmit={onCreateUser} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5" noValidate>
              <Field label="Email" htmlFor="new-user-email">
                <Input id="new-user-email" type="email" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="user@example.com" />
              </Field>
              <Field label="Display name" htmlFor="new-user-name">
                <Input id="new-user-name" value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="optional" />
              </Field>
              <Field label="Role" htmlFor="new-user-role">
                <Select id="new-user-role" value={role} onChange={(e) => setRole(e.target.value as "viewer" | "analyst" | "admin")}>
                  <option value="viewer">viewer (read-only)</option>
                  <option value="analyst">analyst</option>
                  <option value="admin">admin</option>
                </Select>
              </Field>
              <Field label="Password (min 12 chars)" htmlFor="new-user-pass">
                <Input id="new-user-pass" type="password" autoComplete="new-password" minLength={12} required value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
              <div className="flex items-end">
                <Button type="submit" icon="plus" loading={createUser.isPending} className="w-full">Create user</Button>
              </div>
            </form>
            {users.isPending ? (
              <Spinner label="Loading users" />
            ) : users.isError ? (
              <ErrorState error={users.error} onRetry={() => users.refetch()} />
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Email</Th>
                    <Th>Name</Th>
                    <Th>Role</Th>
                    <Th>Active</Th>
                    <Th>Created</Th>
                  </tr>
                </thead>
                <tbody>
                  {(users.data?.items ?? []).map((u) => (
                    <tr key={u.id}>
                      <Td className="text-sm">{u.email}</Td>
                      <Td className="text-xs text-muted">{u.display_name || "—"}</Td>
                      <Td><Tag className="uppercase">{u.role}</Tag></Td>
                      <Td className="text-xs">{u.is_active ? "yes" : "no"}</Td>
                      <Td className="whitespace-nowrap text-xs text-muted">{formatDate(u.created_at)}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}

      {can("auditlog:read") && (
        <Card>
          <CardHeader title="Security audit log" subtitle="Authentication events and every mutation, most recent 50" />
          {logs.isPending ? (
            <Spinner label="Loading audit log" />
          ) : logs.isError ? (
            <ErrorState error={logs.error} onRetry={() => logs.refetch()} />
          ) : (logs.data?.items.length ?? 0) === 0 ? (
            <EmptyState icon="info" title="No audit log entries" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>When</Th>
                  <Th>Action</Th>
                  <Th>Resource</Th>
                  <Th>IP</Th>
                  <Th>Detail</Th>
                </tr>
              </thead>
              <tbody>
                {logs.data!.items.map((l) => (
                  <tr key={l.id}>
                    <Td className="whitespace-nowrap text-xs text-muted" title={formatDate(l.created_at)}>{formatRelative(l.created_at)}</Td>
                    <Td className="font-mono text-xs">{l.action}</Td>
                    <Td className="text-xs text-muted">{l.resource_type}{l.resource_id ? ` · ${l.resource_id.slice(0, 8)}` : ""}</Td>
                    <Td className="text-xs text-muted">{l.ip_address || "—"}</Td>
                    <Td className="max-w-[320px] truncate font-mono text-[11px] text-muted" title={JSON.stringify(l.detail)}>
                      {JSON.stringify(l.detail)}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      )}
    </div>
  );
}
