"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { HealthStatus, WorkspaceBootstrap } from "@/lib/types";

interface WorkspaceContextValue {
  workspace: WorkspaceBootstrap | null;
  health: HealthStatus | null;
  loading: boolean;
  error: string | null;
  refresh: () => Promise<void>;
}

const WorkspaceContext = createContext<WorkspaceContextValue>({
  workspace: null,
  health: null,
  loading: true,
  error: null,
  refresh: async () => {},
});

export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const [workspace, setWorkspace] = useState<WorkspaceBootstrap | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [boot, h] = await Promise.all([api.bootstrap(), api.health()]);
      setWorkspace(boot);
      setHealth(h);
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
    <WorkspaceContext.Provider value={{ workspace, health, loading, error, refresh }}>
      {children}
    </WorkspaceContext.Provider>
  );
}

export function useWorkspace() {
  return useContext(WorkspaceContext);
}
