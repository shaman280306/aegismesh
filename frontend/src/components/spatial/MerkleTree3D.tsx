"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { Layers, TreePine } from "lucide-react";

export function MerkleTree3D({
  leafCount,
  rootHash,
  integrityValid,
  height = 250,
}: {
  leafCount: number;
  rootHash: string;
  integrityValid: boolean;
  height?: number;
}) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [use2D, setUse2D] = useState(false);

  const clampedLeaves = useMemo(() => Math.max(1, Math.min(leafCount || 1, 16)), [leafCount]);

  useEffect(() => {
    if (use2D) return;
    const el = containerRef.current;
    if (!el) return;

    let frameId = 0;
    let disposed = false;
    let renderer: import("three").WebGLRenderer | null = null;
    let ro: ResizeObserver | null = null;
    const geos: Array<import("three").BufferGeometry> = [];
    const mats: Array<import("three").Material> = [];

    const reducedMotion =
      typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    import("three")
      .then((THREE) => {
        if (disposed || !containerRef.current) return;
        const container = containerRef.current;
        const w = Math.max(container.clientWidth, 300);
        const h = Math.max(container.clientHeight, height);
        try {
          renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: "low-power" });
        } catch {
          setUse2D(true);
          return;
        }
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        renderer.setSize(w, h);
        container.innerHTML = "";
        container.appendChild(renderer.domElement);

        const scene = new THREE.Scene();
        const camera = new THREE.PerspectiveCamera(42, w / h, 0.1, 100);
        camera.position.set(0, 1.5, 7.2);
        camera.lookAt(0, 0.2, 0);

        scene.add(new THREE.AmbientLight(0xffffff, 0.9));
        const light = new THREE.DirectionalLight(integrityValid ? 0x10b981 : 0xe11d48, 1.0);
        light.position.set(4, 6, 4);
        scene.add(light);

        const treeGroup = new THREE.Group();
        scene.add(treeGroup);

        // Root crystal at apex
        const rootGeo = new THREE.OctahedronGeometry(0.45, 0);
        const rootMat = new THREE.MeshStandardMaterial({
          color: integrityValid ? 0x059669 : 0xe11d48,
          roughness: 0.2,
          metalness: 0.25,
        });
        geos.push(rootGeo);
        mats.push(rootMat);
        const rootMesh = new THREE.Mesh(rootGeo, rootMat);
        rootMesh.position.set(0, 1.65, 0);
        treeGroup.add(rootMesh);

        // Intermediate internal nodes + leaf cubes linked in 3D space
        const spacing = 4.8 / Math.max(clampedLeaves - 1, 1);
        for (let i = 0; i < clampedLeaves; i++) {
          const x = clampedLeaves === 1 ? 0 : -2.4 + i * spacing;
          const z = Math.sin(i * 0.7) * 0.45;
          const leafGeo = new THREE.BoxGeometry(0.28, 0.28, 0.28);
          const leafMat = new THREE.MeshStandardMaterial({
            color: 0x2563eb,
            roughness: 0.35,
          });
          geos.push(leafGeo);
          mats.push(leafMat);
          const leafMesh = new THREE.Mesh(leafGeo, leafMat);
          leafMesh.position.set(x, -1.0, z);
          treeGroup.add(leafMesh);

          const mid = new THREE.Vector3(x * 0.48, 0.3, z * 0.45);
          const lineGeo = new THREE.BufferGeometry().setFromPoints([
            new THREE.Vector3(x, -0.85, z),
            mid,
            rootMesh.position,
          ]);
          const lineMat = new THREE.LineBasicMaterial({
            color: integrityValid ? 0x0891b2 : 0xe11d48,
            transparent: true,
            opacity: 0.65,
          });
          geos.push(lineGeo);
          mats.push(lineMat);
          treeGroup.add(new THREE.Line(lineGeo, lineMat));
        }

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

        const renderLoop = () => {
          if (disposed || !renderer) return;
          if (!reducedMotion) {
            treeGroup.rotation.y += 0.004;
          }
          renderer.render(scene, camera);
          frameId = window.requestAnimationFrame(renderLoop);
        };
        renderLoop();
      })
      .catch(() => {
        if (!disposed) setUse2D(true);
      });

    return () => {
      disposed = true;
      if (frameId) window.cancelAnimationFrame(frameId);
      if (ro) ro.disconnect();
      geos.forEach((g) => g.dispose());
      mats.forEach((m) => m.dispose());
      if (renderer) {
        renderer.dispose();
        renderer.domElement.remove();
      }
    };
  }, [clampedLeaves, integrityValid, use2D, height]);

  return (
    <div className="rounded-xl border border-borderSubtle bg-slatePanel overflow-hidden">
      <div className="px-4 py-2.5 border-b border-borderSubtle flex items-center justify-between bg-slateElevated/50">
        <div className="flex items-center gap-2 text-xs font-semibold text-steelPlatinum">
          <TreePine className="h-4 w-4 text-emeraldVerified" />
          <span>Merkle Transparency Structure ({leafCount} leaves)</span>
          <span className="font-mono text-[11px] text-steelMuted">
            Root: {rootHash ? `${rootHash.slice(0, 12)}...` : "empty"}
          </span>
        </div>
        <button
          onClick={() => setUse2D((v) => !v)}
          className="inline-flex items-center gap-1 px-2 py-1 rounded border border-borderSubtle bg-slatePanel text-[11px] font-mono text-amberGold"
        >
          <Layers className="h-3 w-3" />
          <span>{use2D ? "3D View" : "2D View"}</span>
        </button>
      </div>

      {!use2D ? (
        <div ref={containerRef} style={{ height }} className="w-full bg-obsidian/40" />
      ) : (
        <div style={{ minHeight: height }} className="p-4 flex items-center justify-center bg-obsidian/40">
          <div className="text-center space-y-3">
            <div className="inline-block px-3 py-1 rounded border border-emeraldVerified/40 bg-emeraldVerified/10 font-mono text-xs text-emeraldVerified">
              STH Root: {rootHash ? `${rootHash.slice(0, 20)}...` : "empty"}
            </div>
            <div className="flex flex-wrap justify-center gap-1.5 max-w-lg">
              {Array.from({ length: clampedLeaves }).map((_, i) => (
                <span
                  key={i}
                  className="px-2 py-0.5 rounded bg-slateElevated border border-borderSubtle text-[10px] font-mono text-amberGold"
                >
                  Leaf #{i}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
