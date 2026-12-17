import { render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import App from "../App";

export function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });
}

export function errorResponse(status: number, code: string, message: string, details?: unknown): Response {
  return jsonResponse({ error: { code, message, details } }, status);
}

type Handler = (url: URL, init?: RequestInit) => Response | Promise<Response> | undefined;

export function mockFetch(handler: Handler) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const res = await handler(url, init);
    if (!res) throw new Error(`unhandled fetch: ${init?.method ?? "GET"} ${url.pathname}${url.search}`);
    return res;
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

export function renderApp(initialPath = "/") {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 0 }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

export const ADMIN_ME = {
  user: {
    id: "u-1",
    email: "admin@example.com",
    display_name: "Administrator",
    role: "admin",
    is_active: true,
    created_at: "2026-01-01T00:00:00Z",
  },
  csrf_token: "csrf-token",
  permissions: [
    "servers:read", "servers:write", "servers:delete", "servers:test",
    "audits:read", "audits:create", "audits:delete", "audits:retry",
    "findings:read", "reports:read", "reports:create", "rules:read",
    "users:manage", "auditlog:read", "settings:read",
  ],
};

export function page<T>(items: T[], total = items.length) {
  return { items, total, limit: 50, offset: 0 };
}

export const SAMPLE_FINDING = {
  id: "f-1",
  server_id: "s-1",
  server_name: "web-01",
  rule_id: "SSH-001",
  audit_id: "a-1",
  category: "ssh",
  severity: "high",
  status: "open",
  result_status: "FAIL",
  title: "SSH root login is disabled",
  description: "root login policy",
  expected: "PermitRootLogin no",
  actual: "PermitRootLogin yes — root login is permitted (yes)",
  evidence: [{ source: "sshd -T", description: "Effective PermitRootLogin value", excerpt: "permitrootlogin yes" }],
  recommendation: "Set PermitRootLogin no.",
  first_seen_at: "2026-01-02T10:00:00Z",
  last_seen_at: "2026-01-03T10:00:00Z",
  resolved_at: null,
  times_seen: 2,
};
