import { describe, expect, it } from "vitest";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { ADMIN_ME, SAMPLE_FINDING, errorResponse, jsonResponse, mockFetch, page, renderApp } from "./utils";

describe("login flow", () => {
  it("shows an error when credentials are rejected", async () => {
    mockFetch((url, init) => {
      if (url.pathname === "/api/v1/auth/me") return errorResponse(401, "unauthenticated", "authentication required");
      if (url.pathname === "/api/v1/auth/login" && init?.method === "POST") {
        return errorResponse(401, "invalid_credentials", "invalid email or password");
      }
      return undefined;
    });
    renderApp("/login");
    await screen.findByRole("heading", { name: "Sign in" });
    await userEvent.type(screen.getByLabelText("Email"), "admin@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "wrong-password");
    await userEvent.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByText("invalid email or password")).toBeInTheDocument();
  });

  it("redirects to the login page when the session is missing", async () => {
    mockFetch((url) => {
      if (url.pathname === "/api/v1/auth/me") return errorResponse(401, "unauthenticated", "authentication required");
      return undefined;
    });
    renderApp("/servers");
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
  });
});

describe("navigation shell", () => {
  it("shows all eight primary destinations", async () => {
    mockFetch((url) => {
      if (url.pathname === "/api/v1/auth/me") return jsonResponse(ADMIN_ME);
      if (url.pathname === "/api/v1/servers") return jsonResponse(page([]));
      if (url.pathname === "/api/v1/audits") return jsonResponse(page([]));
      if (url.pathname === "/api/v1/findings") return jsonResponse(page([]));
      return undefined;
    });
    renderApp("/servers");
    const nav = await screen.findByRole("navigation", { name: "Main navigation" });
    for (const label of ["Overview", "Servers", "Security Audits", "Findings", "Reports", "Security Rules", "Docs", "Settings"]) {
      expect(within(nav).getByRole("link", { name: label })).toBeInTheDocument();
    }
    expect(await screen.findByText("admin@example.com")).toBeInTheDocument();
  });
});

describe("findings page", () => {
  it("renders findings from the API and applies severity filters to the query", async () => {
    const fetchMock = mockFetch((url) => {
      if (url.pathname === "/api/v1/auth/me") return jsonResponse(ADMIN_ME);
      if (url.pathname === "/api/v1/servers") return jsonResponse(page([]));
      if (url.pathname === "/api/v1/findings") {
        const severity = url.searchParams.get("severity");
        if (severity === "critical") return jsonResponse(page([]));
        return jsonResponse(page([SAMPLE_FINDING]));
      }
      return undefined;
    });
    renderApp("/findings");
    expect(await screen.findByText("SSH root login is disabled")).toBeInTheDocument();
    expect(screen.getByText("web-01")).toBeInTheDocument();
    expect(screen.getByText("2×")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Filter by severity"), "critical");
    expect(await screen.findByText("No findings match these filters")).toBeInTheDocument();
    await waitFor(() => {
      const calls = fetchMock.mock.calls.map((c) => String(c[0]));
      expect(calls.some((u) => u.includes("/api/v1/findings") && u.includes("severity=critical"))).toBe(true);
    });
  });

  it("shows evidence and recommendation on the finding detail view", async () => {
    mockFetch((url) => {
      if (url.pathname === "/api/v1/auth/me") return jsonResponse(ADMIN_ME);
      if (url.pathname === `/api/v1/findings/${SAMPLE_FINDING.id}`) return jsonResponse(SAMPLE_FINDING);
      return undefined;
    });
    renderApp(`/findings/${SAMPLE_FINDING.id}`);
    expect(await screen.findByText("PermitRootLogin yes — root login is permitted (yes)")).toBeInTheDocument();
    expect(screen.getByText("sshd -T")).toBeInTheDocument();
    expect(screen.getByText("permitrootlogin yes")).toBeInTheDocument();
    expect(screen.getByText(/Set PermitRootLogin no/)).toBeInTheDocument();
  });

  it("shows the empty state when there are no findings", async () => {
    mockFetch((url) => {
      if (url.pathname === "/api/v1/auth/me") return jsonResponse(ADMIN_ME);
      if (url.pathname === "/api/v1/servers") return jsonResponse(page([]));
      if (url.pathname === "/api/v1/findings") return jsonResponse(page([]));
      return undefined;
    });
    renderApp("/findings");
    expect(await screen.findByText("No open findings")).toBeInTheDocument();
  });
});

describe("docs center", () => {
  it("lists documentation categories and opens an article", async () => {
    mockFetch((url) => {
      if (url.pathname === "/api/v1/auth/me") return jsonResponse(ADMIN_ME);
      return undefined;
    });
    const user = userEvent.setup();
    renderApp("/docs");
    expect(await screen.findByRole("heading", { name: "Documentation" })).toBeInTheDocument();
    const link = screen.getByRole("link", { name: /Security Score/ });
    await user.click(link);
    expect(await screen.findByRole("heading", { level: 1, name: "Security Score" })).toBeInTheDocument();
    expect(screen.getByText("On this page")).toBeInTheDocument();
    expect(screen.getByText(/coverage = 100/)).toBeInTheDocument();
  });

  it("shows a not-found state for unknown articles", async () => {
    mockFetch((url) => (url.pathname === "/api/v1/auth/me" ? jsonResponse(ADMIN_ME) : undefined));
    renderApp("/docs/concepts/nope");
    expect(await screen.findByText("Documentation article not found")).toBeInTheDocument();
  });
});
