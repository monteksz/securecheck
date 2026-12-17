// Fetch wrapper: cookie session, JSON errors, CSRF header on unsafe methods.
export class ApiError extends Error {
  status: number;
  code: string;
  details?: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const CSRF_COOKIE = "sc_csrf";

function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

export function csrfToken(): string | null {
  return readCookie(CSRF_COOKIE);
}

export interface ApiOptions {
  method?: "GET" | "POST" | "DELETE";
  body?: unknown;
  params?: Record<string, string | number | boolean | null | undefined>;
  signal?: AbortSignal;
}

export async function apiFetch<T>(path: string, opts: ApiOptions = {}): Promise<T> {
  const method = (opts.method ?? "GET").toUpperCase();
  const url = new URL(`/api/v1${path}`, window.location.origin);
  if (opts.params) {
    for (const [k, v] of Object.entries(opts.params)) {
      if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v));
    }
  }
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && method !== "HEAD") {
    const token = csrfToken();
    if (token) headers["X-CSRF-Token"] = token;
  }
  let res: Response;
  try {
    res = await fetch(url.toString(), {
      method,
      headers,
      credentials: "include",
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      signal: opts.signal,
    });
  } catch (err) {
    if ((err as Error).name === "AbortError") throw err;
    throw new ApiError(0, "network_error", "Could not reach the SecureCheck API");
  }
  if (res.status === 204) return undefined as T;
  const contentType = res.headers.get("content-type") ?? "";
  const data: unknown = contentType.includes("json") ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) {
    const envelope = data && typeof data === "object" && "error" in data
      ? (data as { error?: { code?: string; message?: string; details?: unknown } }).error
      : undefined;
    const error = new ApiError(
      res.status,
      envelope?.code ?? "http_error",
      envelope?.message ?? `Request failed with status ${res.status}`,
      envelope?.details,
    );
    if (res.status === 401 && !path.startsWith("/auth/login")) {
      window.dispatchEvent(new CustomEvent("securecheck:unauthenticated"));
    }
    throw error;
  }
  return data as T;
}

export async function apiDownload(path: string): Promise<{ blob: Blob; filename: string | null }> {
  const url = path.startsWith("/api/") ? path : `/api/v1${path}`;
  const res = await fetch(url, { credentials: "include" });
  if (!res.ok) {
    let code = "download_failed";
    let message = `Download failed (${res.status})`;
    try {
      const body = (await res.json()) as { error?: { code?: string; message?: string } };
      if (body.error?.code) code = body.error.code;
      if (body.error?.message) message = body.error.message;
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, code, message);
  }
  const disposition = res.headers.get("content-disposition") ?? "";
  const m = disposition.match(/filename="?([^";]+)"?/i);
  return { blob: await res.blob(), filename: m ? m[1] : null };
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof Error) return err.message;
  return "Unexpected error";
}

export function errorCode(err: unknown): string {
  return err instanceof ApiError ? err.code : "unknown";
}
