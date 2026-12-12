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
}

const WorkspaceContext = createContext<WorkspaceContextValue>({
  workspace: null,
  health: null,
  pendingApprovalsCount: 0,
  loading: true,
  error: null,
  refresh: async () => {},
});

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const [workspace, setWorkspace] = useState<WorkspaceBootstrap | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [pendingApprovalsCount, setPendingApprovalsCount] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [boot, h] = await Promise.all([api.bootstrap(), api.health()]);
      setApiAuthToken(boot.access_token);
      setWorkspace(boot);
      setHealth(h);
      try {
        const pending = await api.listApprovals(boot.organization.id, "PENDING");
        setPendingApprovalsCount(pending.length);
      } catch {
        setPendingApprovalsCount(0);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to connect to AegisMesh Control Plane");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return (
    <WorkspaceContext.Provider
      value={{ workspace, health, pendingApprovalsCount, loading, error, refresh }}
    >
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  return useContext(WorkspaceContext);
}
