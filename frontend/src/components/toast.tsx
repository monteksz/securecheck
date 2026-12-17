import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { Icon } from "./icons";
import { cn } from "./ui";

type ToastTone = "success" | "error" | "info";
interface ToastItem {
  id: number;
  tone: ToastTone;
  title: string;
  detail?: string;
}

interface ToastApi {
  push: (tone: ToastTone, title: string, detail?: string) => void;
}

const ToastCtx = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(1);

  const push = useCallback((tone: ToastTone, title: string, detail?: string) => {
    const id = nextId.current++;
    setItems((prev) => [...prev.slice(-3), { id, tone, title, detail }]);
    window.setTimeout(() => setItems((prev) => prev.filter((i) => i.id !== id)), 6000);
  }, []);

  const api = useMemo(() => ({ push }), [push]);

  return (
    <ToastCtx.Provider value={api}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[min(22rem,calc(100vw-2rem))] flex-col gap-2" aria-live="polite">
        {items.map((t) => (
          <div
            key={t.id}
            className={cn(
              "pointer-events-auto flex items-start gap-2.5 rounded-lg border bg-surface px-3.5 py-3 text-sm shadow-lg",
              t.tone === "success" && "border-emerald-500/40",
              t.tone === "error" && "border-rose-500/40",
              t.tone === "info" && "border-border",
            )}
            role={t.tone === "error" ? "alert" : "status"}
          >
            <Icon
              name={t.tone === "error" ? "findings" : t.tone === "success" ? "check" : "info"}
              size={16}
              className={cn("mt-0.5 shrink-0", t.tone === "error" ? "text-rose-500" : t.tone === "success" ? "text-emerald-500" : "text-muted")}
            />
            <div className="min-w-0">
              <div className="font-medium text-fg">{t.title}</div>
              {t.detail && <div className="mt-0.5 text-xs leading-5 text-muted">{t.detail}</div>}
            </div>
            <button
              type="button"
              className="ml-auto rounded p-0.5 text-muted hover:bg-raised hover:text-fg"
              onClick={() => setItems((prev) => prev.filter((i) => i.id !== t.id))}
              aria-label="Dismiss notification"
            >
              <Icon name="x" size={13} />
            </button>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

export function useToast(): ToastApi {
  const ctx = useContext(ToastCtx);
  if (!ctx) throw new Error("useToast must be used inside ToastProvider");
  return ctx;
}
