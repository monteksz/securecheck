import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import { Icon, type IconName } from "./icons";

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

// --------------------------------------------------------------------------- Button
type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "outline";
type ButtonSize = "sm" | "md";

const buttonVariants: Record<ButtonVariant, string> = {
  primary: "bg-accent text-accent-fg hover:bg-accent/90 shadow-sm",
  secondary: "bg-raised text-fg hover:bg-raised/70 border border-border",
  ghost: "text-fg/80 hover:bg-raised hover:text-fg",
  danger: "bg-rose-600 text-white hover:bg-rose-600/90 shadow-sm",
  outline: "border border-border bg-surface text-fg hover:bg-raised",
};

const buttonSizes: Record<ButtonSize, string> = {
  sm: "h-8 px-2.5 text-xs gap-1.5",
  md: "h-9 px-3.5 text-sm gap-2",
};

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: IconName;
  loading?: boolean;
}

export function Button({ variant = "primary", size = "md", icon, loading, children, className, disabled, ...rest }: ButtonProps) {
  return (
    <button
      type={rest.type ?? "button"}
      className={cn(
        "inline-flex items-center justify-center rounded-lg font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50",
        buttonVariants[variant],
        buttonSizes[size],
        className,
      )}
      disabled={disabled || loading}
      {...rest}
    >
      {loading ? (
        <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-current border-t-transparent" aria-hidden />
      ) : (
        icon && <Icon name={icon} size={size === "sm" ? 14 : 16} />
      )}
      {children}
    </button>
  );
}

// --------------------------------------------------------------------------- Card
export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("rounded-xl border border-border bg-surface shadow-card", className)}>{children}</div>;
}

export function CardHeader({ title, subtitle, actions, className }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4", className)}>
      <div>
        <h2 className="text-sm font-semibold tracking-tight text-fg">{title}</h2>
        {subtitle && <p className="mt-0.5 text-xs text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function CardContent({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("p-5", className)}>{children}</div>;
}

// --------------------------------------------------------------------------- Form controls
export function Field({ label, hint, error, htmlFor, children }: { label: string; hint?: ReactNode; error?: string | null; htmlFor?: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="block text-xs font-medium text-fg/90">
        {label}
      </label>
      {children}
      {hint && !error && <p className="text-xs text-muted">{hint}</p>}
      {error && (
        <p className="text-xs text-rose-600 dark:text-rose-400" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}

const controlClass =
  "w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-fg placeholder:text-muted/70 focus:border-accent/70 disabled:opacity-60";

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return <input className={cn(controlClass, "h-9", className)} {...rest} />;
}

export function Textarea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea className={cn(controlClass, "min-h-[96px] font-mono text-xs", className)} {...rest} />;
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cn(controlClass, "h-9 pr-8", className)} {...rest}>
      {children}
    </select>
  );
}

export function Checkbox({ label, className, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: ReactNode }) {
  return (
    <label className={cn("flex cursor-pointer items-start gap-2.5 text-sm text-fg/90", className)}>
      <input type="checkbox" className="mt-0.5 h-4 w-4 rounded border-border bg-surface accent-[rgb(var(--accent))]" {...rest} />
      <span>{label}</span>
    </label>
  );
}

// --------------------------------------------------------------------------- Layout helpers
export function ProgressBar({ value, tone = "accent", label }: { value: number; tone?: "accent" | "amber" | "rose"; label?: string }) {
  const clamped = Math.max(0, Math.min(100, value));
  const toneClass = tone === "rose" ? "bg-rose-500" : tone === "amber" ? "bg-amber-500" : "bg-accent";
  return (
    <div className="flex items-center gap-2" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(clamped)} aria-label={label ?? "progress"}>
      <div className="h-1.5 w-full min-w-[60px] overflow-hidden rounded-full bg-raised">
        <div className={cn("h-full rounded-full transition-all", toneClass)} style={{ width: `${clamped}%` }} />
      </div>
      <span className="w-9 shrink-0 text-right text-[11px] tabular-nums text-muted">{Math.round(clamped)}%</span>
    </div>
  );
}

export function Kpi({ label, value, hint, icon }: { label: string; value: ReactNode; hint?: ReactNode; icon?: IconName }) {
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-2">
        <div>
          <div className="text-xs font-medium uppercase tracking-wide text-muted">{label}</div>
          <div className="mt-1.5 text-2xl font-semibold tabular-nums tracking-tight text-fg">{value}</div>
          {hint && <div className="mt-1 text-xs text-muted">{hint}</div>}
        </div>
        {icon && (
          <div className="rounded-lg border border-border bg-raised p-2 text-accent">
            <Icon name={icon} size={18} />
          </div>
        )}
      </div>
    </Card>
  );
}

// --------------------------------------------------------------------------- States
export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-sm text-muted" role="status">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-muted/40 border-t-accent" aria-hidden />
      {label}…
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : "Something went wrong";
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-rose-500/30 bg-rose-500/5 px-5 py-8 text-center" role="alert">
      <Icon name="findings" size={22} className="text-rose-500" />
      <div>
        <p className="text-sm font-medium text-fg">Could not load data</p>
        <p className="mt-1 text-xs text-muted">{message}</p>
      </div>
      {onRetry && (
        <Button variant="outline" size="sm" icon="refresh" onClick={onRetry}>
          Retry
        </Button>
      )}
    </div>
  );
}

export function EmptyState({ title, description, icon = "info", action }: { title: string; description?: ReactNode; icon?: IconName; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-5 py-10 text-center">
      <div className="rounded-full border border-border bg-raised p-3 text-muted">
        <Icon name={icon} size={20} />
      </div>
      <p className="text-sm font-medium text-fg">{title}</p>
      {description && <p className="max-w-md text-xs leading-5 text-muted">{description}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function Alert({ tone = "info", title, children }: { tone?: "info" | "warning" | "danger" | "success"; title?: ReactNode; children?: ReactNode }) {
  const tones = {
    info: "border-sky-500/30 bg-sky-500/5 text-sky-700 dark:text-sky-300",
    warning: "border-amber-500/30 bg-amber-500/5 text-amber-700 dark:text-amber-300",
    danger: "border-rose-500/30 bg-rose-500/5 text-rose-700 dark:text-rose-300",
    success: "border-emerald-500/30 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300",
  } as const;
  return (
    <div className={cn("flex gap-3 rounded-lg border px-3.5 py-3 text-xs leading-5", tones[tone])} role={tone === "danger" ? "alert" : "note"}>
      <Icon name={tone === "danger" || tone === "warning" ? "findings" : "info"} size={16} className="mt-0.5 shrink-0" />
      <div className="min-w-0">
        {title && <div className="font-semibold">{title}</div>}
        {children && <div className={cn(title ? "mt-0.5" : undefined, "text-fg/80")}>{children}</div>}
      </div>
    </div>
  );
}

// --------------------------------------------------------------------------- Table
export function Table({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cn("w-full overflow-x-auto", className)}>
      <table className="w-full border-collapse text-sm">{children}</table>
    </div>
  );
}

export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <th className={cn("whitespace-nowrap border-b border-border px-4 py-2.5 text-left text-[11px] font-semibold uppercase tracking-wide text-muted", className)}>
      {children}
    </th>
  );
}

export function Td({ children, className, colSpan, title }: { children?: ReactNode; className?: string; colSpan?: number; title?: string }) {
  return (
    <td colSpan={colSpan} title={title} className={cn("border-b border-border/60 px-4 py-3 align-top text-fg/90", className)}>
      {children}
    </td>
  );
}
