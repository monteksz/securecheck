import { createContext, useContext, useEffect, useMemo, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { qk, useMe } from "./queries";
import type { User } from "./types";
import { ApiError } from "./api";

interface AuthState {
  user: User | null;
  permissions: string[];
  loading: boolean;
  can: (permission: string) => boolean;
}

const AuthCtx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const me = useMe(true);

  useEffect(() => {
    const onUnauth = () => {
      qc.invalidateQueries({ queryKey: qk.me });
    };
    window.addEventListener("securecheck:unauthenticated", onUnauth);
    return () => window.removeEventListener("securecheck:unauthenticated", onUnauth);
  }, [qc]);

  const value = useMemo<AuthState>(() => {
    const unauthorized = me.error instanceof ApiError && me.error.status === 401;
    const data = unauthorized ? undefined : me.data;
    return {
      user: data?.user ?? null,
      permissions: data?.permissions ?? [],
      loading: me.isPending,
      can: (permission: string) => data?.permissions.includes(permission) ?? false,
    };
  }, [me.data, me.error, me.isPending]);

  return <AuthCtx.Provider value={value}>{children}</AuthCtx.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthCtx);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}

export function usePermission(permission: string): boolean {
  const { can } = useAuth();
  return can(permission);
}
