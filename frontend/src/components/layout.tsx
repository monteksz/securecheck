import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../lib/auth";
import { useLogout } from "../lib/queries";
import { Icon, type IconName } from "./icons";
import { Button, cn } from "./ui";

interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  end?: boolean;
}

export const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Overview", icon: "overview", end: true },
  { to: "/servers", label: "Servers", icon: "servers" },
  { to: "/audits", label: "Security Audits", icon: "audit" },
  { to: "/findings", label: "Findings", icon: "findings" },
  { to: "/reports", label: "Reports", icon: "reports" },
  { to: "/rules", label: "Security Rules", icon: "rules" },
  { to: "/docs", label: "Docs", icon: "docs" },
  { to: "/settings", label: "Settings", icon: "settings" },
];

function useTheme() {
  const [theme, setTheme] = useState<"light" | "dark">(() =>
    typeof document !== "undefined" && document.documentElement.classList.contains("dark") ? "dark" : "light",
  );
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
    try {
      localStorage.setItem("sc-theme", theme);
    } catch {
      /* storage disabled */
    }
  }, [theme]);
  return { theme, toggle: () => setTheme((t) => (t === "dark" ? "light" : "dark")) };
}

export function ThemeToggle() {
  const { theme, toggle } = useTheme();
  return (
    <button
      type="button"
      onClick={toggle}
      className="rounded-lg border border-border bg-surface p-2 text-muted hover:bg-raised hover:text-fg"
      aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
      title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
    >
      <Icon name={theme === "dark" ? "sun" : "moon"} size={16} />
    </button>
  );
}

function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col">
      <Link to="/" onClick={onNavigate} className="flex items-center gap-2.5 px-4 py-4">
        <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent text-accent-fg">
          <Icon name="shield" size={18} />
        </span>
        <span>
          <span className="block text-sm font-semibold tracking-tight text-fg">SecureCheck</span>
          <span className="block text-[10px] uppercase tracking-widest text-muted">Read-only audits</span>
        </span>
      </Link>
      <nav className="mt-2 flex-1 space-y-0.5 px-2.5" aria-label="Main navigation">
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            end={item.end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors",
                isActive ? "bg-accent/10 text-accent" : "text-fg/75 hover:bg-raised hover:text-fg",
              )
            }
          >
            <Icon name={item.icon} size={17} />
            {item.label}
          </NavLink>
        ))}
      </nav>
      <div className="border-t border-border px-4 py-3 text-[11px] leading-5 text-muted">
        Read-only by design. No remediation, no shell, no changes to targets.
      </div>
    </div>
  );
}

export function AppShell() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { user } = useAuth();
  const logout = useLogout();
  const navigate = useNavigate();
  const location = useLocation();

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const onLogout = async () => {
    try {
      await logout.mutateAsync();
    } finally {
      navigate("/login", { replace: true });
    }
  };

  return (
    <div className="flex min-h-screen bg-bg">
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-60 border-r border-border bg-surface lg:block">
        <SidebarContent />
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 lg:hidden" role="presentation">
          <div className="absolute inset-0 bg-slate-950/60" onClick={() => setMobileOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-64 border-r border-border bg-surface shadow-xl">
            <div className="flex items-center justify-end px-3 pt-3">
              <button
                type="button"
                className="rounded-lg p-1.5 text-muted hover:bg-raised"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation"
              >
                <Icon name="x" size={16} />
              </button>
            </div>
            <SidebarContent onNavigate={() => setMobileOpen(false)} />
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col lg:pl-60">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-border bg-bg/85 px-4 backdrop-blur sm:px-6">
          <button
            type="button"
            className="rounded-lg border border-border bg-surface p-2 text-muted hover:bg-raised lg:hidden"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
          >
            <Icon name="menu" size={16} />
          </button>
          <div className="hidden text-xs text-muted lg:block">
            Linux security auditing platform · evidence-based, read-only
          </div>
          <div className="flex items-center gap-2">
            <ThemeToggle />
            {user && (
              <div className="hidden items-center gap-2 rounded-lg border border-border bg-surface px-2.5 py-1.5 sm:flex">
                <span className="flex h-6 w-6 items-center justify-center rounded-full bg-accent/15 text-[11px] font-semibold uppercase text-accent">
                  {(user.display_name || user.email).slice(0, 1)}
                </span>
                <span className="max-w-[160px] truncate text-xs text-fg">{user.email}</span>
                <span className="rounded border border-border px-1.5 py-0.5 text-[10px] uppercase tracking-wide text-muted">
                  {user.role}
                </span>
              </div>
            )}
            <Button variant="ghost" size="sm" icon="logout" onClick={onLogout} loading={logout.isPending}>
              <span className="hidden sm:inline">Sign out</span>
            </Button>
          </div>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight text-fg sm:text-2xl">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}
