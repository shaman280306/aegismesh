"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { Lock, LogOut, ShieldCheck, Sparkles, UserPlus } from "lucide-react";
import { api } from "@/lib/api";
import { useWorkspace } from "@/components/layout/WorkspaceContext";
import { StatusBadge } from "@/components/layout/StatusBadge";

export default function LoginPage() {
  const router = useRouter();
  const { workspace, setSession, logout } = useWorkspace();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [fullName, setFullName] = useState("");
  const [orgName, setOrgName] = useState("AegisMesh Enterprise SecOps");
  const [orgSlug, setOrgSlug] = useState("");
  const [role, setRole] = useState("RESEARCHER");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (mode === "login") {
        const sess = await api.login(email, password);
        setSession(sess);
      } else {
        const slug = orgSlug.trim() || orgName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
        const sess = await api.registerUser({
          email,
          full_name: fullName || email.split("@")[0],
          password,
          org_name: orgName,
          org_slug: slug || `org-${Date.now()}`,
          role,
        });
        setSession(sess);
      }
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleDemoLogin() {
    setBusy(true);
    setError(null);
    try {
      const sess = await api.bootstrap();
      setSession(sess);
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Demo bootstrap failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="max-w-5xl mx-auto grid grid-cols-1 lg:grid-cols-2 gap-6 py-4">
      <div className="rounded-xl border border-borderSubtle bg-slatePanel p-7 flex flex-col justify-between space-y-6">
        <div className="space-y-4">
          <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-full bg-amberGold/10 border border-amberGold/30 text-amberGold text-[11px] font-mono">
            <Lock className="h-3.5 w-3.5" />
            <span>ENTERPRISE RBAC & TENANT GATEWAY</span>
          </div>
          <h1 className="text-2xl font-semibold text-steelPlatinum tracking-tight">
            Zero-Trust Control Plane Authentication
          </h1>
          <p className="text-xs text-steelMuted leading-relaxed">
            Authenticate with scoped HS256 JWT credentials (`OWNER`, `ADMIN`, `RESEARCHER`, `VIEWER`) or launch a
            zero-friction Demo Researcher workspace to evaluate AegisMesh V4 end-to-end.
          </p>

          <div className="space-y-2.5 pt-2 text-xs">
            <div className="rounded border border-borderSubtle bg-obsidian p-3 flex items-center gap-2.5">
              <ShieldCheck className="h-4 w-4 text-emeraldVerified shrink-0" />
              <span className="text-steelPlatinum">Strict organization_id isolation across agents, RAG, and A2A</span>
            </div>
            <div className="rounded border border-borderSubtle bg-obsidian p-3 flex items-center gap-2.5">
              <Sparkles className="h-4 w-4 text-amberGold shrink-0" />
              <span className="text-steelPlatinum">Scoped `am_live_` Service API Keys managed in Settings Vault</span>
            </div>
          </div>
        </div>

        {workspace && (
          <div className="rounded-lg border border-borderSubtle bg-obsidian p-4 space-y-2 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-mono text-[11px] text-steelMuted">CURRENT SESSION</span>
              <StatusBadge label={workspace.user.role} />
            </div>
            <div className="font-medium text-steelPlatinum">{workspace.user.email}</div>
            <div className="font-mono text-[11px] text-steelMuted">{workspace.organization.name}</div>
            <button
              onClick={logout}
              className="mt-2 inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-crimsonBlocked/40 bg-crimsonBlocked/10 text-crimsonBlocked text-[11px]"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-borderSubtle bg-slatePanel p-7 space-y-5">
        <div className="flex rounded-md border border-borderSubtle bg-obsidian p-1 text-xs">
          <button
            type="button"
            onClick={() => setMode("login")}
            className={`flex-1 py-2 rounded font-medium ${
              mode === "login" ? "bg-amberGold/15 text-amberGold border border-amberGold/30" : "text-steelMuted"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => setMode("register")}
            className={`flex-1 py-2 rounded font-medium ${
              mode === "register" ? "bg-amberGold/15 text-amberGold border border-amberGold/30" : "text-steelMuted"
            }`}
          >
            Create Organization Account
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} className="space-y-3 text-xs">
          {mode === "register" && (
            <>
              <div>
                <label className="block text-[11px] font-mono text-steelMuted mb-1">Full Name</label>
                <input
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Principal Architect"
                  className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-steelPlatinum"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-[11px] font-mono text-steelMuted mb-1">Organization Name</label>
                  <input
                    required
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-steelPlatinum"
                  />
                </div>
                <div>
                  <label className="block text-[11px] font-mono text-steelMuted mb-1">RBAC Role</label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                    className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
                  >
                    <option value="OWNER">OWNER</option>
                    <option value="ADMIN">ADMIN</option>
                    <option value="RESEARCHER">RESEARCHER</option>
                    <option value="VIEWER">VIEWER</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-[11px] font-mono text-steelMuted mb-1">Organization Slug (optional)</label>
                <input
                  value={orgSlug}
                  onChange={(e) => setOrgSlug(e.target.value)}
                  placeholder="aegismesh-enterprise"
                  className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 font-mono text-steelPlatinum"
                />
              </div>
            </>
          )}

          <div>
            <label className="block text-[11px] font-mono text-steelMuted mb-1">Work Email</label>
            <input
              required
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@enterprise.local"
              className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-steelPlatinum"
            />
          </div>
          <div>
            <label className="block text-[11px] font-mono text-steelMuted mb-1">Password</label>
            <input
              required
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="••••••••"
              className="w-full rounded border border-borderSubtle bg-obsidian px-3 py-2 text-steelPlatinum"
            />
          </div>

          {error && <div className="text-xs font-mono text-crimsonBlocked">{error}</div>}

          <button
            type="submit"
            disabled={busy}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-md bg-amberGold/15 hover:bg-amberGold/25 border border-amberGold/45 text-amberGold font-medium disabled:opacity-50"
          >
            {mode === "register" ? <UserPlus className="h-4 w-4" /> : <Lock className="h-4 w-4" />}
            <span>{mode === "register" ? "Register & Issue JWT" : "Sign In"}</span>
          </button>
        </form>

        <div className="pt-3 border-t border-borderSubtle">
          <button
            type="button"
            onClick={() => void handleDemoLogin()}
            disabled={busy}
            className="w-full py-2 rounded-md border border-borderSubtle bg-obsidian hover:border-amberGold/40 text-xs font-mono text-steelPlatinum"
          >
            One-Click Demo Researcher Access
          </button>
        </div>
      </div>
    </div>
  );
}
