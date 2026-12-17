import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "./api";
import type {
  Audit,
  AuditLogEntry,
  AuditResult,
  CompareResponse,
  ConnectionTestResponse,
  Finding,
  HostKey,
  MeResponse,
  Page,
  Report,
  Rule,
  Server,
  ServerDetail,
  SettingsInfo,
  User,
} from "./types";

type Params = Record<string, string | number | boolean | null | undefined>;

export const qk = {
  me: ["me"] as const,
  servers: (p?: Params) => ["servers", p ?? {}] as const,
  server: (id: string) => ["server", id] as const,
  audits: (p?: Params) => ["audits", p ?? {}] as const,
  audit: (id: string) => ["audit", id] as const,
  auditResults: (id: string, p?: Params) => ["audit-results", id, p ?? {}] as const,
  auditFindings: (id: string) => ["audit-findings", id] as const,
  compare: (a: string, b: string) => ["compare", a, b] as const,
  findings: (p?: Params) => ["findings", p ?? {}] as const,
  finding: (id: string) => ["finding", id] as const,
  reports: (p?: Params) => ["reports", p ?? {}] as const,
  rules: (p?: Params) => ["rules", p ?? {}] as const,
  rule: (id: string) => ["rule", id] as const,
  settings: ["settings"] as const,
  users: ["users"] as const,
  auditLogs: (p?: Params) => ["audit-logs", p ?? {}] as const,
};

export function useMe(enabled = true) {
  return useQuery({
    queryKey: qk.me,
    queryFn: () => apiFetch<MeResponse>("/auth/me"),
    enabled,
    retry: false,
  });
}

export function useServers(params: Params = {}) {
  return useQuery({
    queryKey: qk.servers(params),
    queryFn: () => apiFetch<Page<Server>>("/servers", { params }),
  });
}

export function useServer(id: string | undefined) {
  return useQuery({
    queryKey: qk.server(id ?? ""),
    queryFn: () => apiFetch<ServerDetail>(`/servers/${id}`),
    enabled: Boolean(id),
  });
}

export function useAudits(params: Params = {}, options: { refetchInterval?: number | false } = {}) {
  return useQuery({
    queryKey: qk.audits(params),
    queryFn: () => apiFetch<Page<Audit>>("/audits", { params }),
    refetchInterval: options.refetchInterval,
  });
}

export function useAudit(id: string | undefined) {
  return useQuery({
    queryKey: qk.audit(id ?? ""),
    queryFn: () => apiFetch<Audit>(`/audits/${id}`),
    enabled: Boolean(id),
    refetchInterval: (query) => {
      const status = query.state.data?.status;
      return status === "queued" || status === "running" ? 2000 : false;
    },
  });
}

export function useAuditResults(id: string | undefined, params: Params = {}, enabled = true) {
  return useQuery({
    queryKey: qk.auditResults(id ?? "", params),
    queryFn: () => apiFetch<Page<AuditResult>>(`/audits/${id}/results`, { params }),
    // results only exist once the audit completed; enabling lazily avoids caching an empty list
    // from while the job was still queued/running.
    enabled: Boolean(id) && enabled,
  });
}

export function useAuditFindings(id: string | undefined) {
  return useQuery({
    queryKey: qk.auditFindings(id ?? ""),
    queryFn: () => apiFetch<AuditResult[]>(`/audits/${id}/findings`),
    enabled: Boolean(id),
  });
}

export function useCompare(auditId: string | undefined, otherId: string | undefined) {
  return useQuery({
    queryKey: qk.compare(auditId ?? "", otherId ?? ""),
    queryFn: () => apiFetch<CompareResponse>(`/audits/${auditId}/compare/${otherId}`),
    enabled: Boolean(auditId && otherId),
    retry: false,
  });
}

export function useFindings(params: Params = {}) {
  return useQuery({
    queryKey: qk.findings(params),
    queryFn: () => apiFetch<Page<Finding>>("/findings", { params }),
  });
}

export function useFinding(id: string | undefined) {
  return useQuery({
    queryKey: qk.finding(id ?? ""),
    queryFn: () => apiFetch<Finding>(`/findings/${id}`),
    enabled: Boolean(id),
  });
}

export function useReports(params: Params = {}) {
  return useQuery({
    queryKey: qk.reports(params),
    queryFn: () => apiFetch<Page<Report>>("/reports", { params }),
  });
}

export function useRules(params: Params = {}) {
  return useQuery({
    queryKey: qk.rules(params),
    queryFn: () => apiFetch<Page<Rule>>("/rules", { params }),
  });
}

export function useSettingsInfo(enabled = true) {
  return useQuery({
    queryKey: qk.settings,
    queryFn: () => apiFetch<SettingsInfo>("/settings"),
    enabled,
  });
}

export function useUsers(enabled: boolean) {
  return useQuery({
    queryKey: qk.users,
    queryFn: () => apiFetch<Page<User>>("/users", { params: { limit: 100 } }),
    enabled,
  });
}

export function useAuditLogs(params: Params = {}, enabled = true) {
  return useQuery({
    queryKey: qk.auditLogs(params),
    queryFn: () => apiFetch<Page<AuditLogEntry>>("/audit-logs", { params }),
    enabled,
  });
}

// ------------------------------------------------------------------ mutations
export function useLogin() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { email: string; password: string }) =>
      apiFetch<MeResponse>("/auth/login", { method: "POST", body }),
    onSuccess: () => qc.invalidateQueries(),
  });
}

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => apiFetch<{ message: string }>("/auth/logout", { method: "POST" }),
    onSuccess: () => {
      qc.clear();
    },
  });
}

export function useCreateServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: unknown) => apiFetch<Server>("/servers", { method: "POST", body }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });
}

export function useDeleteServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => apiFetch<void>(`/servers/${id}`, { method: "DELETE" }),
    onSuccess: () => qc.invalidateQueries(),
  });
}

export function useTestServer() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, mode }: { id: string; mode: "probe" | "auth" }) =>
      apiFetch<ConnectionTestResponse>(`/servers/${id}/test`, { method: "POST", body: { mode } }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["server"] });
      qc.invalidateQueries({ queryKey: ["servers"] });
    },
  });
}

export function usePinHostKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, fingerprint }: { id: string; fingerprint: string }) =>
      apiFetch<HostKey>(`/servers/${id}/host-key`, { method: "POST", body: { fingerprint } }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["server"] });
    },
  });
}

export function useRemoveHostKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => apiFetch<void>(`/servers/${id}/host-key`, { method: "DELETE" }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["server"] });
    },
  });
}

export function useStartAudit() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ serverId, categories }: { serverId: string; categories?: string[] }) =>
      apiFetch<Audit>(`/servers/${serverId}/audits`, {
        method: "POST",
        body: categories && categories.length ? { categories } : {},
      }),
    onSuccess: () => qc.invalidateQueries(),
  });
}

export function useAuditAction(kind: "retry" | "cancel" | "delete") {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (auditId: string) =>
      apiFetch<Audit | void>(`/audits/${auditId}${kind === "delete" ? "" : `/${kind}`}`, {
        method: kind === "delete" ? "DELETE" : "POST",
      }),
    onSuccess: () => qc.invalidateQueries(),
  });
}

export function useCreateReport() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { audit_id: string; format: "json" | "pdf" }) =>
      apiFetch<Report>("/reports", { method: "POST", body }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["reports"] }),
  });
}

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { email: string; password: string; display_name: string; role: string }) =>
      apiFetch<User>("/users", { method: "POST", body }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });
}
