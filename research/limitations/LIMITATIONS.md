# V6 Empirical & Methodological Limitations (`research/limitations/`)

1. Finite test suites and bounded model checking cannot prove zero defects or zero risk (`O(N)` bounds apply).
2. Local host lacks OpenJDK/TLC (`java: NOT FOUND`), so `.tla` specs are checked via a mirrored Python bounded BFS verifier.
3. Mutation testing uses 8 targeted security bypass mutants inside an isolated temp copy rather than exhaustive whole-repo AST fuzzing.
4. OWASP AISVS 1.0 conformance uses an internal self-assessment adapter (`official_certification: false`).
5. Single-worker local SQLite constraints preclude modeling cross-host distributed lock clustering (`AISVS-C8.4` remains `NOT_TESTED`).
