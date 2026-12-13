"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Layers, Pause, Play, Sparkles } from "lucide-react";

export interface SpatialAgentNode {
  id: string;
  label: string;
  role: string;
  status: string; // ACTIVE | REVOKED | QUARANTINED
}

export interface SpatialAgentEdge {
  source: string;
  target: string;
  label: string;
  tainted?: boolean;
}

export function SpatialAgentNetwork3D({
  nodes,
  edges,
  title = "Spatial Multi-Agent DEAG Trust Mesh",
  height = 340,
}: {
  nodes: SpatialAgentNode[];
  edges: SpatialAgentEdge[];
  title?: string;
  height?: number;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [viewMode, setViewMode] = useState<"3d" | "2d">("3d");
  const [paused, setPaused] = useState(false);
  const [webglUnavailable, setWebglUnavailable] = useState(false);

  const displayNodes = useMemo(() => {
    if (nodes.length > 0) return nodes.slice(0, 12);
    return [
      { id: "sup", label: "Supervisor", role: "SUPERVISOR", status: "ACTIVE" },
      { id: "res", label: "Researcher", role: "RESEARCHER", status: "ACTIVE" },
      { id: "val", label: "Validator", role: "VALIDATOR", status: "ACTIVE" },
      { id: "exe", label: "Executor", role: "EXECUTOR", status: "ACTIVE" },
    ];
  }, [nodes]);

  const displayEdges = useMemo(() => {
    if (edges.length > 0) return edges.slice(0, 16);
    if (displayNodes.length >= 2) {
      return displayNodes.slice(0, -1).map((n, i) => ({
        source: n.id,
        target: displayNodes[i + 1].id,
        label: "DELEGATES",
        tainted: false,
      }));
    }
    return [];
  }, [edges, displayNodes]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches) {
      setPaused(true);
    }
  }, []);

  useEffect(() => {
    if (viewMode !== "3d") return;
    const el = containerRef.current;
    if (!el) return;

    let frameId = 0;
    let disposed = false;
    let renderer: import("three").WebGLRenderer | null = null;
    let ro: ResizeObserver | null = null;
    const geometries: Array<import("three").BufferGeometry> = [];
    const materials: Array<import("three").Material> = [];

    import("three")
      .then((THREE) => {
        if (disposed || !containerRef.current) return;
        const container = containerRef.current;
        const w = Math.max(container.clientWidth, 320);
        const h = Math.max(container.clientHeight, height);

        try {
          renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
        } catch {
          setWebglUnavailable(true);
          setViewMode("2d");
          return;
        }
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        renderer.setSize(w, h);
        container.innerHTML = "";
        container.appendChild(renderer.domElement);

        const scene = new THREE.Scene();
        const camera = new THREE.PerspectiveCamera(44, w / h, 0.1, 100);
        camera.position.set(0, 3.2, 8.2);
        camera.lookAt(0, 0, 0);

        const ambient = new THREE.AmbientLight(0xffffff, 0.85);
        scene.add(ambient);
        const dir = new THREE.DirectionalLight(0x38bdf8, 1.1);
        dir.position.set(5, 8, 6);
        scene.add(dir);

        // Subtle spatial grid ring
        const gridHelper = new THREE.GridHelper(10, 14, 0x94a3b8, 0xcbd5e1);
        gridHelper.position.y = -1.4;
        (gridHelper.material as import("three").Material).transparent = true;
        (gridHelper.material as import("three").Material).opacity = 0.35;
        scene.add(gridHelper);

        const group = new THREE.Group();
        scene.add(group);

        const posMap = new Map<string, import("three").Vector3>();
        const count = displayNodes.length;
        const radius = Math.max(2.1, Math.min(3.4, count * 0.45));
        const nodeMeshes: Array<{ mesh: import("three").Mesh; baseY: number; phase: number }> = [];

        displayNodes.forEach((n, idx) => {
          const angle = (idx / Math.max(count, 1)) * Math.PI * 2;
          const x = Math.cos(angle) * radius;
          const z = Math.sin(angle) * radius;
          const y = n.role === "SUPERVISOR" ? 0.65 : n.role === "EXECUTOR" ? -0.35 : 0.15;
          const pos = new THREE.Vector3(x, y, z);
          posMap.set(n.id, pos);

          const isBad = n.status === "REVOKED" || n.status === "QUARANTINED";
          const color = isBad
            ? 0xe11d48
            : n.role === "SUPERVISOR"
            ? 0x2563eb
            : n.role === "RESEARCHER"
            ? 0x0891b2
            : n.role === "VALIDATOR"
            ? 0x4f46e5
            : 0x059669;

          const geo = new THREE.OctahedronGeometry(0.42, 1);
          const mat = new THREE.MeshStandardMaterial({
            color,
            roughness: 0.25,
            metalness: 0.2,
          });
          geometries.push(geo);
          materials.push(mat);

          const mesh = new THREE.Mesh(geo, mat);
          mesh.position.copy(pos);
          group.add(mesh);
          nodeMeshes.push({ mesh, baseY: y, phase: idx * 0.8 });

          const haloGeo = new THREE.RingGeometry(0.56, 0.62, 24);
          const haloMat = new THREE.MeshBasicMaterial({
            color,
            side: THREE.DoubleSide,
            transparent: true,
            opacity: 0.45,
          });
          geometries.push(haloGeo);
          materials.push(haloMat);
          const halo = new THREE.Mesh(haloGeo, haloMat);
          halo.rotation.x = Math.PI / 2;
          halo.position.set(x, y - 0.5, z);
          group.add(halo);
        });

        displayEdges.forEach((e) => {
          const p1 = posMap.get(e.source);
          const p2 = posMap.get(e.target);
          if (!p1 || !p2) return;
          const lineGeo = new THREE.BufferGeometry().setFromPoints([p1, p2]);
          const lineMat = new THREE.LineBasicMaterial({
            color: e.tainted ? 0xe11d48 : 0x2563eb,
            transparent: true,
            opacity: e.tainted ? 0.9 : 0.6,
          });
          geometries.push(lineGeo);
          materials.push(lineMat);
          const line = new THREE.Line(lineGeo, lineMat);
          group.add(line);
        });

        ro = new ResizeObserver((entries) => {
          if (!renderer || !containerRef.current) return;
          for (const entry of entries) {
            const nw = Math.max(entry.contentRect.width, 300);
            const nh = Math.max(entry.contentRect.height, height);
            camera.aspect = nw / nh;
            camera.updateProjectionMatrix();
            renderer.setSize(nw, nh);
          }
        });
        ro.observe(container);

        let t = 0;
        const animate = () => {
          if (disposed || !renderer) return;
          if (!paused) {
            t += 0.012;
            group.rotation.y = t * 0.35;
            for (const item of nodeMeshes) {
              item.mesh.position.y = item.baseY + Math.sin(t * 2 + item.phase) * 0.08;
            }
          }
          renderer.render(scene, camera);
          frameId = window.requestAnimationFrame(animate);
        };
        animate();
      })
      .catch(() => {
        if (!disposed) {
          setWebglUnavailable(true);
          setViewMode("2d");
        }
      });

    return () => {
      disposed = true;
      if (frameId) window.cancelAnimationFrame(frameId);
      if (ro) ro.disconnect();
      geometries.forEach((g) => g.dispose());
      materials.forEach((m) => m.dispose());
      if (renderer) {
        renderer.dispose();
        renderer.domElement.remove();
      }
    };
  }, [displayNodes, displayEdges, viewMode, paused, height]);

  return (
    <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden shadow-sm">
      <div className="px-4 py-3 border-b border-borderSubtle flex flex-wrap items-center justify-between gap-2 bg-slateElevated/50">
        <div className="flex items-center gap-2">
          <Sparkles className="h-4 w-4 text-amberGold" />
          <span className="text-xs font-semibold text-steelPlatinum tracking-tight">{title}</span>
          <span className="text-[11px] font-mono text-steelMuted">
            ({displayNodes.length} nodes / {displayEdges.length} edges)
          </span>
        </div>
        <div className="flex items-center gap-2">
          {viewMode === "3d" && (
            <button
              onClick={() => setPaused((p) => !p)}
              className="inline-flex items-center gap-1 px-2 py-1 rounded border border-borderSubtle bg-slatePanel text-[11px] text-steelMuted hover:text-steelPlatinum"
              aria-label={paused ? "Resume 3D orbit" : "Pause 3D orbit"}
            >
              {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
              <span>{paused ? "Resume" : "Pause"}</span>
            </button>
          )}
          <button
            onClick={() => setViewMode((m) => (m === "3d" ? "2d" : "3d"))}
            disabled={webglUnavailable}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-borderSubtle bg-slatePanel text-[11px] font-mono text-amberGold hover:border-amberGold/50 disabled:opacity-50"
          >
            <Layers className="h-3 w-3" />
            <span>{viewMode === "3d" ? "Switch 2D Fallback" : "Switch 3D View"}</span>
          </button>
        </div>
      </div>

      {viewMode === "3d" ? (
        <div ref={containerRef} style={{ height }} className="w-full relative bg-obsidian/40" />
      ) : (
        <div style={{ minHeight: height }} className="p-4 flex flex-col justify-center bg-obsidian/40">
          <svg viewBox="0 0 640 240" className="w-full h-56" role="img" aria-label="2D fallback multi-agent graph">
            {displayEdges.map((e, i) => {
              const sIdx = displayNodes.findIndex((n) => n.id === e.source);
              const tIdx = displayNodes.findIndex((n) => n.id === e.target);
              if (sIdx < 0 || tIdx < 0) return null;
              const x1 = 90 + (sIdx % 4) * 150;
              const y1 = 70 + Math.floor(sIdx / 4) * 90;
              const x2 = 90 + (tIdx % 4) * 150;
              const y2 = 70 + Math.floor(tIdx / 4) * 90;
              return (
                <line
                  key={`${e.source}-${e.target}-${i}`}
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke={e.tainted ? "#E11D48" : "#2563EB"}
                  strokeWidth={e.tainted ? 2.5 : 1.5}
                  strokeDasharray={e.tainted ? "5 4" : undefined}
                />
              );
            })}
            {displayNodes.map((n, i) => {
              const cx = 90 + (i % 4) * 150;
              const cy = 70 + Math.floor(i / 4) * 90;
              const isBad = n.status === "REVOKED" || n.status === "QUARANTINED";
              return (
                <g key={n.id}>
                  <circle
                    cx={cx}
                    cy={cy}
                    r={22}
                    fill={isBad ? "#FFE4E6" : "#DBEAFE"}
                    stroke={isBad ? "#E11D48" : "#2563EB"}
                    strokeWidth={2}
                  />
                  <text x={cx} y={cy + 36} textAnchor="middle" fontSize="11" fill="currentColor" className="font-mono">
                    {n.label}
                  </text>
                </g>
              );
            })}
          </svg>
        </div>
      )}
    </div>
  );
}
