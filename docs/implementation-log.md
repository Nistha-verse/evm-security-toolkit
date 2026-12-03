# Implementation log

This log records completed roadmap milestones and their boundaries. The
corresponding milestone commits contain the implementation changes; validation
results are recorded in the milestone reports.

## Completed

### Stage 1 — EVM instruction decoder

- Added fork-aware legacy instruction decoding through Cancun, including
  PUSH0–PUSH32, PC tracking, opcode availability, and undefined-byte handling.
- Truncated PUSH immediates are zero-padded as legacy EVM execution requires
  and separately identified for callers.
- Decoder output alone does not establish instruction reachability or contract
  behavior.
- Commit: `08481d2` (`Add EVM instruction decoder`).

### Stage 2 — Basic blocks and control-flow graph

- Added basic-block boundaries and sequential, static jump, conditional,
  dynamic, invalid-jump, and fallthrough edges.
- A static destination is linked only when a direct PUSH supplies it and it
  identifies a decoded JUMPDEST boundary. Other targets remain unresolved.
- Reachability distinguishes known graph paths, statically unreachable blocks,
  and JUMPDEST blocks whose reachability is uncertain because of a dynamic
  jump. This analysis does not yet model stack values or prove runtime paths.
- Commit: `4b61143` (`Build basic block control-flow graph`).

### Stage 3 — Stack modelling and data-flow foundation

- Added fork-aware stack effects for every opcode recognized by the decoder,
  underflow and 1024-item overflow checks, block stack states, and explicit
  inconsistent-height diagnostics.
- Added 256-bit wrapping constant propagation for selected arithmetic,
  equality, zero-test, and bitwise operations. Unsupported calculations
  conservatively produce unknown values.
- Tracked symbolic caller, origin, contract address, calldata, memory,
  persistent/transient storage, balance, and call-result values. Joins keep a
  value only when all incoming paths agree.
- Confirmed `SUB` operand ordering against a local Anvil execution:
  `PUSH1 2; PUSH1 3; SUB` returns `1`. Stack analysis still does not establish
  runtime behavior or resolve complex dynamic jumps.
- Commit: `944883e` (`Implement stack data-flow analysis`).

### Stage 4 — Storage and call analysis

- Added storage opcode observations for persistent and transient storage,
  retaining known slots and stored values and flagging invalid stack operands.
- Added conservative memory tracking, bounded to 32 KiB, for full-word MSTORE
  operations and constant-size Keccak preimages. It recognizes formulas
  matching word-key mapping and word-indexed dynamic-array layouts; packed
  arrays and dynamic `bytes`/`string` keys remain unresolved.
- Added CALL, CALLCODE, DELEGATECALL, STATICCALL, CREATE, and CREATE2 operand
  observations. Constant call targets are reduced to EVM's low 160-bit address;
  unresolved targets and creation results remain symbolic.
- These records distinguish opcode presence and CFG reachability from actual
  execution. They do not establish call success, write effects, or exploitability.
- Commit: `47d6fcc` (`Analyze storage accesses and external calls`).

### Stage 5 — Proxy execution reconstruction

- Added `analyze_proxy_execution` without changing the observation-only
  `reconstruct_eip1967` API. It analyzes the supplied runtime bytecode for the
  requested fork and combines pinned observations with stack dataflow.
- A direct implementation dispatch candidate is emitted only when a
  persistent EIP-1967 implementation-slot load is the DELEGATECALL target.
  The result records both PCs, the observed slot target where valid, evidence
  references, confidence, and unresolved limitations.
- Beacon-slot calls are reported as unresolved unless the selector and
  returned-value-to-DELEGATECALL chain are proven; direct delegation to a
  beacon slot is not presented as standard beacon dispatch.
- Conflicting or malformed observations, unreachable calls, dynamic control
  flow, and unknown targets remain explicit. This remains static analysis,
  not EVM execution or general symbolic execution. Account code identity and
  pinned slot observations are correlated only when their identity, block,
  code-existence data, and any supplied runtime code hash are consistent.
- Commit: `4090a28` (`Reconstruct proxy execution paths`).

### Stage 6 — Historical temporal snapshots

- Added serializable schema-versioned `ProtocolSnapshot` and evidence-backed
  relationship records. Validation requires one chain, a pinned block number
  and hash, matching account identities, unique root contracts, and valid
  relationship evidence references. Canonicalization stabilizes collection
  order before JSON serialization.
- Added `Inspector::inspect_snapshot` and explicit block-hash selection.
  The collector resolves the requested block once, then pins every additional
  account and related-code query to that hash. Missing historical blocks fail;
  no query falls back to latest state.
- Captures account/code hashes, requested and EIP-1967 storage, related code,
  beacon `implementation()` calls, provenance, and direct slot/call
  observations. An observed admin-slot address is not treated as effective
  authority. `engine::enrich_snapshot_dependencies` adds fork-aware static
  call-target candidates and unresolved call records for captured root and
  related-contract bytecode; dependency coverage stays unavailable until run,
  while effective authority remains partial.
- Tests cover schema validation, duplicate identities, stable serialization,
  explicit historical number/hash equivalence, unresolved block hashes,
  snapshot size limits, static/unknown/unreachable dependencies, related-code
  analysis, conflicting bytecode observations, malformed bytecode, and hash
  mismatches. Snapshot data is evidence, not proof of proxy execution,
  dependency completeness, or authority.
- Commit: `f0736b6` (`Add historical contract snapshots`).

### Stage 7 — Runtime bytecode identity and audited-build verification

- Added source-content Keccak-256 commitments to the inventory. Compilation
  unit identity now includes those commitments as well as compiler identity,
  settings, paths, and remappings.
- Added runtime Keccak comparison, exact byte-for-byte comparison, and a
  separate template comparison that masks only compiler-reported link and
  immutable reference ranges. Solidity metadata bytes are not stripped.
- Added source/build metadata comparison and an API that recompiles with the
  configured `solc` before comparing inventories. Audited-build assessment is
  a match only when source/build metadata and exact deployed runtime agree.
- Missing source commitments, malformed reference data, linked libraries, and
  immutable values remain inconclusive. The API treats the supplied inventory
  as the audited baseline but cannot authenticate its audit provenance.
- Tests cover changed source commitments, exact runtime matches and
  mismatches, link/immutable masking, malformed ranges, and reproducible
  compilation against a real local `solc` when available.
- Commit: `89cd99c` (`Verify deployed runtime against audited builds`).

### Stage 8 — Security-aware snapshot diffs

- Added `engine::compare_snapshots` for validated snapshots on the same chain
  with pinned, strictly increasing block numbers. It compares runtime code,
  captured storage values, proxy/dependency/authority relationships, and
  build-verification records.
- Missing code, storage, and build-verification observations are represented
  as unresolved coverage changes; absence is not interpreted as code removal,
  storage clearing, or a failed verification. Changes include any available
  evidence references and distinguish direct chain observations, static
  candidates, validation outputs, and unresolved results.
- Added compiler-evidence-gated storage-layout comparison. It marks
  malformed or incomplete compiler data inconclusive and identifies removed
  or moved entries, type changes, overlaps, and non-appended additions.
  Appending storage and source-level renames can remain compatible when
  positions and types are preserved. Compatibility is not a proof of semantic
  equivalence or upgrade safety.
- Tests cover runtime, storage, relationship, build-verification, and
  storage-layout changes; missing evidence and observations; malformed
  layouts; invalid and duplicate layout inputs; and chain/block constraints.
- Validation passed: `cargo check --workspace`, `cargo test --workspace`
  (132 tests passed), `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check`. One parallel test run hit a transient compiler-test
  `Broken pipe`; the isolated test and a subsequent full suite both passed.
- Commit: `4ee8a18` (`Compare protocol snapshots and assess upgrade changes`).

### Stage 9 — Trust and authority reconstruction

- Added a deterministic trust graph projection over validated snapshot
  addresses and relationships. Edges retain the source relationship status,
  evidence references, and a basis distinguishing direct observations,
  static reconstruction, inference, and unresolved hypotheses.
- EIP-1967 admin-slot edges are explicitly marked as not establishing
  effective authority. Static dependency edges remain call-target candidates,
  and beacon implementation results do not prove proxy dispatch.
- Authority coverage is partial when admin-slot or explicit authority evidence
  exists and unavailable otherwise. The current snapshot/RPC interfaces do not
  acquire owner/role observations, beacon-administrator attribution, or
  privileged-function proofs; no such relationships are fabricated.
- Tests cover admin-slot uncertainty, static dependency evidence, absent and
  unresolved authority data, conflicting code observations, and deterministic
  graph output under relationship reordering.
- Validation passed: `cargo check --workspace`, `cargo test --workspace`
  (137 tests), `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check`.
- Commit: `f251690` (`Reconstruct trust and authority relationships`).

### Stage 10 — Security drift analysis

- Added `engine::analyze_security_drift` over validated, block-pinned snapshot
  comparisons. Results carry before/after state, change descriptions, evidence
  references, confidence categories, affected assumptions, and concrete
  validation steps.
- Covered runtime identity, storage values/layouts, implementation and beacon
  configuration, admin-slot observations, dependencies, authority claims,
  build-verification results, and missing observation coverage. Report retains
  each snapshot's capability coverage.
- Drift results do not assert exploitability. Missing observations, static
  candidates, slot values, beacon results, and incomplete compiler evidence
  retain their respective uncertainty.
- Tests cover runtime identity and evidence, missing-contract coverage,
  authority uncertainty, compatible/incompatible and missing storage-layout
  inputs, and deterministic report coverage ordering.
- `cargo check --workspace`, `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check` passed. `cargo test --workspace` intermittently failed in
  the existing compiler malformed-output fixture when tests ran in parallel;
  that test passed in isolation and the complete suite passed with
  `RUST_TEST_THREADS=1 cargo test --workspace` (143 tests).
- Commit: `94c1641` (`Add security drift analysis`).

### Stage 11 — Reporting and CLI

- Added reusable pretty-JSON and structured Markdown rendering in the `report`
  crate, including nested fields and explicit empty-result rendering.
- Report tests passed. Workspace validation passed with
  `cargo check --workspace`, `RUST_TEST_THREADS=1 cargo test --workspace`
  (144 tests), `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check`.
- Report commits: `b536cba` (`Add JSON and Markdown report rendering`) and
  `d98f3f4` (`Record report crate dependencies in lockfile`).
- Added CLI workflows for fork-aware decode/CFG analysis, snapshot collection,
  proxy execution, snapshot comparison, trust graph reconstruction, drift
  reports, runtime verification, and reproducible build verification. All
  commands can emit JSON or Markdown; scan can save an inventory and build
  verification writes its record to a separate snapshot.
- Added four CLI end-to-end tests for JSON decode, Markdown output, snapshot
  drift, and explicit failure on invalid input.
- `cargo check --workspace`, `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check` passed. `cargo test --workspace` passed once (148 tests)
  and failed on a later parallel rerun in the existing compiler malformed-
  output fixture; the complete suite passed with
  `RUST_TEST_THREADS=1 cargo test --workspace` (148 tests).
- CLI commit: `a584549` (`Expose analysis workflows through the CLI`).

### Stage 12 — Release hardening

- Added a 64 MiB aggregate Solidity source budget shared by project roots and
  imported files, while preserving the 16 MiB per-file and 100,000-file
  limits. Reads are bounded even if a file grows after its size is checked.
  Aggregate-size, per-file-size, and source-count failures remain explicit in
  diagnostics and import resolutions.
- Bounded CLI JSON input to 128 MiB with a size check and a capped read, so
  snapshots, inventories, and storage-layout inputs cannot be read without
  limit.
- Tightened EIP-1967 admin-slot attribution: a nonzero slot is only described
  as observed when its root contract and block context are valid. This still
  records a slot value, not effective authority.
- Updated malformed-output compiler fixtures to consume Standard JSON input
  before returning output. This targets a fixture race without changing
  production subprocess handling.
- README documents the enforced input limits. `cargo check --workspace`,
  `cargo test --workspace` (151 tests), `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check` passed. One earlier parallel workspace test run failed
  at the malformed-output fixture assertion; the final workspace run passed,
  five focused fixture runs passed, and three repeated compiler-crate test
  runs passed. The intermittent failure was not reproduced, so it remains a
  validation caveat rather than a claimed fixed production defect.
- Commit: `5390559` (`Harden input limits and provenance checks`).

### Corrective analysis review

- Added stack-informed CFG refinement while retaining all syntactic edges.
  Proven-zero JUMPI conditions mark target edges infeasible; proven-nonzero
  conditions mark fallthrough infeasible; unknown values retain both edges as
  unknown. Proxy reconstruction, snapshot dependency analysis, and the CLI CFG
  workflow now consume the refined graph. This establishes abstract static
  feasibility only, not runtime execution.
- Tightened call-target address conversion to accept concrete constants only.
  Mapping-shaped and array-shaped hashes remain non-address abstract values.
- KECCAK propagation now carries its preimage words and exact hash separately
  from Solidity-layout claims. Hash-plus-offset arithmetic preserves the exact
  result where possible without asserting that the value is a mapping or
  dynamic-array slot. Legacy serialized symbolic variants remain readable but
  are no longer emitted by this inference path.
- Added adversarial coverage for zero/nonzero/unknown JUMPI conditions,
  impossible-branch proxy DELEGATECALL, storage hashes used as call targets,
  ordinary hashes, and mapping-/array-shaped hash preimages. Validation and
  CLI JSON/Markdown report rendering now expose the refined feasibility.
- `cargo fmt --all -- --check`, `cargo test --workspace`,
  `cargo clippy --workspace --all-targets -- -D warnings`, and
  `git diff --check` all passed.
- Fix commit: `e92d1a8` (`Refine branch and storage-value analysis`).
