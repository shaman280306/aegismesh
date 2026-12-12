"use client";

import React, { useEffect, useState } from "react";
import { WorkspaceProvider } from "@/components/layout/WorkspaceContext";
import { Sidebar } from "@/components/layout/Sidebar";
import { Topbar } from "@/components/layout/Topbar";
import { CommandPalette } from "@/components/layout/CommandPalette";

export function AppShell({ children }: { children: React.ReactNode }) {
  const [paletteOpen, setPaletteOpen] = useState(false);

  useEffect(() => {
    function handleKey(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    }
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, []);

  return (
    <WorkspaceProvider>
      <div className="flex min-h-screen bg-obsidian text-steelPlatinum">
        <Sidebar />
        <div className="flex-1 flex flex-col min-w-0">
          <Topbar onOpenPalette={() => setPaletteOpen(true)} />
          <main className="flex-1 p-6 overflow-x-hidden">{children}</main>
        </div>
      </div>
      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </WorkspaceProvider>
  );
}
