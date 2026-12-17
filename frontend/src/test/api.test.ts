import { describe, expect, it, vi } from "vitest";
import { ApiError, apiFetch, csrfToken, errorCode, errorMessage } from "../lib/api";

function setCookie(name: string, value: string) {
  document.cookie = `${name}=${value}; path=/`;
}

describe("apiFetch", () => {
  it("parses JSON and sends the CSRF header only on unsafe methods", async () => {
    document.cookie = "sc_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/";
    setCookie("sc_csrf", "tok-123");
    expect(csrfToken()).toBe("tok-123");
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "content-type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);

    await apiFetch("/servers");
    const [, getInit] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect((getInit.headers as Record<string, string>)["X-CSRF-Token"]).toBeUndefined();
    expect(getInit.credentials).toBe("include");

    await apiFetch("/servers", { method: "POST", body: { name: "x" } });
    const [url, postInit] = fetchMock.mock.calls[1] as unknown as [string, RequestInit];
    expect(String(url)).toContain("/api/v1/servers");
    const headers = postInit.headers as Record<string, string>;
    expect(headers["X-CSRF-Token"]).toBe("tok-123");
    expect(headers["Content-Type"]).toBe("application/json");
    expect(postInit.body).toBe(JSON.stringify({ name: "x" }));
  });

  it("builds query params and skips empty values", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ items: [] }), { status: 200, headers: { "content-type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);
    await apiFetch("/findings", { params: { severity: "high", status: undefined, q: "", limit: 25, offset: 0 } });
    const url = new URL(String((fetchMock.mock.calls[0] as unknown as [string])[0]));
    expect(url.searchParams.get("severity")).toBe("high");
    expect(url.searchParams.get("limit")).toBe("25");
    expect(url.searchParams.has("status")).toBe(false);
    expect(url.searchParams.has("q")).toBe(false);
  });

  it("turns the error envelope into an ApiError", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ error: { code: "forbidden", message: "permission 'x' is required" } }), { status: 403, headers: { "content-type": "application/json" } })),
    );
    const err = await apiFetch("/servers", { method: "POST", body: {} }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(403);
    expect((err as ApiError).code).toBe("forbidden");
    expect(errorCode(err)).toBe("forbidden");
    expect(errorMessage(err)).toBe("permission 'x' is required");
  });

  it("dispatches the unauthenticated event on 401 except for the login call", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response(JSON.stringify({ error: { code: "unauthenticated", message: "auth required" } }), { status: 401, headers: { "content-type": "application/json" } })),
    );
    const listener = vi.fn();
    window.addEventListener("securecheck:unauthenticated", listener);
    await apiFetch("/servers").catch(() => undefined);
    expect(listener).toHaveBeenCalledTimes(1);
    await apiFetch("/auth/login", { method: "POST", body: {} }).catch(() => undefined);
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener("securecheck:unauthenticated", listener);
  });

  it("handles 204 and network errors", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response(null, { status: 204 })));
    await expect(apiFetch("/servers/x", { method: "DELETE" })).resolves.toBeUndefined();
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("Failed to fetch"))));
    const err = await apiFetch("/servers").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).code).toBe("network_error");
  });
});
