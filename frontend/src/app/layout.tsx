import type { Metadata } from "next";
import "./globals.css";
import { WorkspaceProvider } from "@/components/layout/WorkspaceContext";
import { Sidebar } from "@/components/layout/Sidebar";
import { Topbar } from "@/components/layout/Topbar";

export const metadata: Metadata = {
  title: "AegisMesh — Multi-Agent AI Security & Trust Assurance",
  description: "Effect-Centric Delegation Assurance Control Plane",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="bg-obsidian text-slate-200 antialiased">
        <WorkspaceProvider>
          <div className="flex min-h-screen">
            <Sidebar />
            <div className="flex-1 flex flex-col min-w-0">
              <Topbar />
              <main className="flex-1 p-6 overflow-x-hidden">{children}</main>
            </div>
          </div>
        </WorkspaceProvider>
      </body>
    </html>
  );
}
