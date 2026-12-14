"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api, setApiAuthToken } from "@/lib/api";
import type { HealthStatus, WorkspaceBootstrap } from "@/lib/types";

interface WorkspaceContextValue {
  workspace: WorkspaceBootstrap | null;
  health: HealthStatus | null;
  pendingApprovalsCount: number;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
  setSession: (session: WorkspaceBootstrap) => void;
  logout: () => void;
}

const STORAGE_KEY = "aegismesh_v4_session";

const WorkspaceContext = createContext<WorkspaceContextValue>({
  workspace: null,
  health: null,
  pendingApprovalsCount: 0,
  loading: true,
  error: null,
  refresh: async () => {},
  setSession: () => {},
  logout: () => {},
});

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const [workspace, setWorkspace] = useState<WorkspaceBootstrap | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const setSession = useCallback((session: WorkspaceBootstrap) => {
    setApiAuthToken(session.access_token);
    setWorkspace(session);
    if (typeof window !== "undefined") {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(session));
    }
  }, []);

  const logout = useCallback(() => {
    setApiAuthToken(null);
    setWorkspace(null);
    if (typeof window !== "undefined") {
      window.localStorage.removeItem(STORAGE_KEY);
    }
  }, []);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      let activeSession: WorkspaceBootstrap | null = null;
      if (typeof window !== "undefined") {
        const raw = window.localStorage.getItem(STORAGE_KEY);
        if (raw) {
          try {
            activeSession = JSON.parse(raw) as WorkspaceBootstrap;
            setApiAuthToken(activeSession.access_token);
          } catch {
            window.localStorage.removeItem(STORAGE_KEY);
          }
        }
      }

      const h = await api.health();
      setHealth(h);

      if (!activeSession) {
        try {
          activeSession = await api.bootstrap();
          setSession(activeSession);
        } catch {
          // Production REQUIRE_AUTH=true disables passwordless demo bootstrap; user authenticates via /login
          setApiAuthToken(null);
          setWorkspace(null);
          return;
        }
      } else {
        try {
          await api.getMe();
          setWorkspace(activeSession);
        } catch {
          try {
            activeSession = await api.bootstrap();
            setSession(activeSession);
          } catch {
            logout();
            return;
          }
        }
      }

      try {
        const pending = await api.listApprovals(activeSession.organization.id, "PENDING");
        setPendingApprovalsCount(pending.length);
      } catch {
        setPendingApprovalsCount(0);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to connect to AegisMesh Control Plane");
    } finally {
      setLoading(false);
    }
  }, [setSession, logout]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <WorkspaceContext.Provider
      value={{ workspace, health, pendingApprovalsCount, loading, error, refresh, setSession, logout }}
    >
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  return useContext(WorkspaceContext);
}
