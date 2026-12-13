# AegisMesh Formal Security Specifications (`formal/`)

This directory contains finite-state formal models for the five most security-critical AegisMesh control-plane protocols:

| Model ID | TLA+ Spec & Config | Bounded Checker Entrypoint | Core Properties Modeled |
| --- | --- | --- | --- |
| `capability_delegation` | `formal/capabilities/CapabilityDelegation.tla`, `.cfg` | `check_capability_delegation_model()` | Child attenuation $\subseteq$ parent, revocation blocking, task binding, single-use nonce consumption, normalization non-expansion |
| `key_rotation` | `formal/key_rotation/KeyRotation.tla`, `.cfg` | `check_key_rotation_model()` | `ACTIVE -> ROTATING_GRACE -> REVOKED` lifecycle, single active key, bounded grace verification, revoked key rejection |
| `human_approval` | `formal/approvals/HumanApproval.tla`, `.cfg` | `check_human_approval_model()` | `PENDING -> APPROVED/REJECTED/EXPIRED/CANCELLED`, tuple binding, no replay, expiration, post-approval taint rejection |
| `audit_ledger` | `formal/audit_ledger/AuditLedger.tla`, `.cfg` | `check_audit_ledger_model()` | Genesis hash linking, serialized append, tamper/delete/reorder/prefix-truncation detection with anchored checkpoint |
| `mcp_integrity` | `formal/mcp_integrity/McpIntegrity.tla`, `.cfg` | `check_mcp_integrity_model()` | Canonical descriptor pinning (`PINNED`), rug-pull drift blocking, quarantine fail-closed enforcement |

## Tooling Note

- TLA+ modules are written in standard TLA+ (`EXTENDS Naturals, FiniteSets, Sequences`) with companion `.cfg` files ready for TLC (`java -cp tla2tools.jar tlc2.TLC`).
- On hosts without a local JVM (including the current Windows CPU workstation where `java` is absent), `formal/model_checker.py` executes a bounded explicit-state BFS invariant verifier mirroring the exact TLA+ state spaces and outputs `formal/verification_results.json`.
- Bounded model checking checks finite state graphs up to explicit state/depth limits and **does not constitute an unbounded theorem proof**. See `MODEL_ASSUMPTIONS.md` and `VERIFICATION_RESULTS.md`.
