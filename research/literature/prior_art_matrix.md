# Prior-Art Positioning Matrix

| Reference / System | Primary Focus | Gap Addressed by AegisMesh |
| :--- | :--- | :--- |
| AgentDojo (NeurIPS 2024) / InjecAgent (ACL 2024) / ToolEmu (ICLR 2024) / AgentDyn (2026) | Tool-using prompt injection & simulated risk benchmarks | AegisMesh evaluates security (`UAR`) and legitimate utility (`TCR`, `FBR`) jointly across multi-agent delegation chains with real SHA-256 resource state proofs. |
| OWASP Top 10 for Agentic Applications (2026) | Risk taxonomy (goal hijacking, tool misuse, privilege abuse) | AegisMesh maps deterministic enforcement controls and automated test gates directly to each category. |
| Microsoft FIDES (2026) | Confidentiality/integrity label propagation with deterministic checks | AegisMesh pairs provenance taint tracking with Ed25519 attenuated delegation chains and independent before/after effect hashing. |
| NeMo Guardrails / Check Point AI Agent Security / Prisma AIRS | Schema guardrails, posture inventory, perimeter filtering | AegisMesh provides an open-source, vendor-neutral developer control plane, SDK, and reproducible benchmark workbench. |
| Multi-Agent Trust Propagation (Sep 2026) & "Ignored, Not Refused" (Oct 2026) | Demonstrates signed tokens alone fail & naive filters inflate false blocks | Motivates AegisMesh's combined `DELEGATION + PROVENANCE + EFFECT` architecture and `FBR` measurement. |
