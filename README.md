# EVM Security Toolkit

A deterministic Solidity project and deployed-EVM inspection toolkit. The current
CLI workflows compile discovered Solidity sources with an explicitly selected
`solc`, build a serializable contract inventory, or collect read-only account
observations and block-pinned protocol snapshots from an HTTP JSON-RPC
endpoint. It also exposes local bytecode, control-flow, proxy, snapshot diff,
authority graph, build-verification, and security-drift workflows. There are no
compiler downloads, project-script execution, transaction signing, or
transaction broadcasting.

## Requirements

- Rust toolchain compatible with the workspace manifest.
- A locally available `solc` executable for compilation.
- An HTTP(S) EVM JSON-RPC endpoint for deployed inspection.
- `anvil` is only needed to run the local EVM integration test; tests do not
  connect to public RPC endpoints.

## Commands

Compile and inventory a project using the exact compiler executable supplied:

```sh
cargo run -p cli -- scan ./my-protocol --solc /path/to/solc
cargo run -p cli -- scan ./my-protocol \
  --solc /path/to/solc \
  --solc-version '=0.8.24' \
  --optimizer \
  --optimizer-runs 200 \
  --evm-version shanghai \
  --inventory-output ./build/inventory.json
```

`--solc-version` is an optional semantic-version requirement. The selected
compiler's reported version is recorded; a mismatch fails instead of selecting
another compiler. Scan emits JSON containing project and compiler diagnostics,
the compilation status, settings, and (only when compilation succeeds) the
normalized inventory. A discovery error or compilation failure results in a
non-zero exit status.
`--inventory-output` saves the raw inventory for verification commands. All
commands emit JSON by default; add `--format markdown` for a readable report.

## Input and project limits

Project discovery reads at most 16 MiB per Solidity source and 64 MiB total
across discovered and imported sources, with a 100,000-source limit. JSON input
files used by CLI analysis commands are limited to 128 MiB. Limit exhaustion is
reported as a diagnostic or an explicit command error rather than treated as
complete input.

Decode bytecode and inspect its basic-block graph locally:

```sh
cargo run -p cli -- decode --bytecode 0x6001600055 --fork cancun
cargo run -p cli -- cfg --bytecode 0x6001600055 --fork cancun --format markdown
```

The CFG command preserves syntactic jump edges and reports stack-proven
JUMPI-edge feasibility separately. A constant zero condition excludes the
jump-target edge; a constant nonzero condition excludes fallthrough. Unknown
conditions retain both possibilities. This is static feasibility analysis,
not proof that a path executes on-chain.

## Runtime bytecode and build verification

The compiler API records a Keccak-256 commitment to each source's UTF-8 bytes;
these commitments are included in compilation-unit identity alongside the
compiler version, settings, paths, and remappings. This prevents two projects
with identical paths but different source contents from sharing a build
identity.

`verify_runtime_bytecode` compares an observed account with compiler runtime
output. Hash and exact-bytecode comparisons use the complete byte sequence,
including Solidity's metadata tail; normalization is limited to hexadecimal
case and an optional `0x` prefix. A separate template comparison may mask only
compiler-reported library-link and immutable-reference ranges. A template
match is not an exact runtime identity, and unresolved library or immutable
bytes make the overall build-equivalence assessment inconclusive.

`verify_reproducible_compilation` invokes the configured compiler again and
compares source commitments, compiler settings and version, and compiler
outputs. `assess_audited_build_equivalence` combines that result with exact
runtime comparison. A match means the observed runtime exactly equals the
reproducibly compiled artifact associated with the supplied inventory. The API
does not authenticate that inventory's audit provenance, establish who
compiled it, or claim equivalence when dynamic bytecode regions remain.

Inspect an address at the latest block, or at a selected block number:

```sh
cargo run -p cli -- inspect \
  --rpc-url "$ETH_RPC_URL" --chain-id 1 --address 0x...

cargo run -p cli -- inspect \
  --chain-id 1 --address 0x... --block 21000000 \
  --storage-slot 0x...
```

`--rpc-url` can be omitted when `ETH_RPC_URL` is set. Chain ID is required and
verified before inspection. The output is JSON and records the resolved block
number and hash. Balance, nonce, code, and storage reads are pinned to that
block hash. ERC-1967 implementation, admin, and beacon slots are included by
default as raw storage observations; use `--no-erc1967-slots` to disable them.
No proxy classification is performed. A zero-balance, zero-nonce, empty-code
account is reported as undetermined without a proof mechanism; a supplied
address is not assumed to be a deployed contract.

Reconstruct EIP-1967 relationship candidates at one pinned block:

```sh
cargo run -p cli -- analyze \
  --rpc-url "$ETH_RPC_URL" --chain-id 1 --address 0x...

cargo run -p cli -- analyze \
  --chain-id 1 --address 0x... --block 21000000
```

The JSON result contains the source address, chain and block reference,
relationships, evidence references, confidence, validation status, coverage,
and diagnostics. The command reads the implementation, beacon, and admin
EIP-1967 slots, checks code at non-zero implementation/beacon addresses, and
calls a code-bearing beacon's `implementation()` function read-only at the same
block. Beacon-returned implementation code is also queried at that pinned
block. Related code and call observations are discarded by the engine if their
chain or block differs from the original inspection.

## EIP-1967 reconstruction limits

[EIP-1967](https://eips.ethereum.org/EIPS/eip-1967) assigns well-known storage
slots for an implementation, an upgrade admin, and a beacon. An implementation
slot may identify code that a proxy intends to use; a beacon's
`implementation()` read may identify another candidate. The admin slot records
an address value only. This toolkit does not establish that it has upgrade
authority.

Proxy dispatch commonly uses `DELEGATECALL`: implementation code executes
while reading and writing the proxy's storage context, and observes the proxy
as `address(this)`. This workflow does not execute or symbolically analyze the
proxy's dispatch code. A non-zero slot plus code at its target is therefore an
evidence-supported candidate, not proof that the source address delegates to
that target, that the target is compatible, or that the proxy is operational.
Beacon calls can fail or return malformed data, and those outcomes remain
unresolved diagnostics rather than successful relationships. Zero or missing
slots are not evidence that an address is not a proxy. Simultaneously non-zero
implementation and beacon slots are reported as conflicting without choosing
one.

## Historical protocol snapshots

The Rust API `Inspector::inspect_snapshot` collects a set of contracts at one
chain ID and block hash. `SnapshotRequest` accepts `BlockSelection::Number` and
`BlockSelection::Hash` for explicit historical state, as well as `Latest`.
After resolving the first account, the collector pins all remaining account,
storage, related-code, and beacon-call reads to that exact block hash. An
unavailable explicit block fails; it is never replaced with latest state.

The versioned `ProtocolSnapshot` records account and runtime bytecode
observations, selected storage (including EIP-1967 slots), related contract
code, beacon `implementation()` call results, direct slot/call relationships,
evidence provenance, and analysis coverage. Canonicalization sorts serialized
collections, and validation rejects mixed chain/block identities or missing
relationship evidence. EIP-1967 slot values are raw observations: they do not
prove active proxy dispatch or effective authority. Generic dependencies are
not inferred by the RPC collector. `engine::enrich_snapshot_dependencies`
adds fork-aware static call-target candidates and unresolved call records when
run; it does not prove execution. The collector reports dependency coverage as
unavailable until that analysis is applied, and authority coverage remains
partial or unavailable; coverage is not proof of effective control.

Collect and save a pinned snapshot, optionally adding static dependency
candidates:

```sh
cargo run -p cli -- snapshot \
  --chain-id 1 --address 0x... --block 21000000 \
  --analyze-dependencies --fork cancun --save-to baseline.json
```

Analyze a saved snapshot, compare two snapshots, or generate a drift report:

```sh
cargo run -p cli -- proxy --snapshot baseline.json --address 0x...
cargo run -p cli -- authority --snapshot baseline.json
cargo run -p cli -- compare --previous baseline.json --current later.json
cargo run -p cli -- drift --previous baseline.json --current later.json \
  --format markdown
```

`compare` and `drift` accept `--storage-layouts` with JSON shaped as
`{"previous":[...],"current":[...]}`; each array item contains `address`,
compiler `layout`, and compiler-artifact `evidence_refs`.

Runtime verification uses the raw inventory saved by `scan`:

```sh
cargo run -p cli -- verify-runtime \
  --inventory ./build/inventory.json --snapshot baseline.json \
  --address 0x... --source-path src/Token.sol --contract Token
```

`verify-build` re-runs the selected compiler against the project and records
the evidence-backed result in a separate snapshot file:

```sh
cargo run -p cli -- verify-build \
  --inventory ./build/inventory.json --project ./my-protocol \
  --solc /path/to/solc --snapshot baseline.json \
  --address 0x... --source-path src/Token.sol --contract Token \
  --output-snapshot verified.json
```

## Snapshot comparison and storage-layout changes

The `engine::compare_snapshots` API compares validated, block-pinned snapshots
from the same chain, with a strictly increasing block number. It reports
runtime-code identity, captured storage values, proxy/dependency/authority
relationships, and recorded build-verification changes. Missing observations
are reported as unresolved coverage changes rather than interpreted as code
removal, cleared storage, or failed verification. Changes include any
available evidence references and a provenance-aware confidence label; changes
are not labeled vulnerabilities or exploitability findings.

Compiler storage layouts can be supplied separately through
`SnapshotStorageLayouts`. Each layout comparison requires compiler-artifact
evidence in its corresponding snapshot. Missing provenance, malformed compiler
output, recursive or incomplete type descriptions, and layouts supplied for
only one side produce an inconclusive assessment. The compatibility check
detects moved or removed entries, changed types, overlapping entries, and
insertions before prior storage; appended entries and source-level renames
remain compatible when their storage positions and types are unchanged. This
is a layout comparison, not a proof of semantic equivalence or upgrade safety.

## Trust and authority graph

The `engine::reconstruct_trust_authority` API projects a validated snapshot
into deterministic address nodes and evidence-backed relationship edges.
EIP-1967 implementation, beacon, and admin slot values remain direct
observations; an admin-slot edge explicitly reports that effective authority
is not established. Beacon implementation call results are not treated as
proof of proxy dispatch. Dependency edges derived by the engine remain static
call-target candidates, not proof of runtime execution or criticality.

The graph marks authority-analysis coverage partial only when snapshot
evidence includes an admin-slot value or an explicit authority claim; otherwise
it is unavailable. The current collector does not query owner/role APIs or
attribute beacon administrators, and the engine does not establish privileged
functions or effective control. Those absences remain limitations rather than
synthetic nodes or conclusions.

## Security drift analysis

The `engine::analyze_security_drift` API compares two validated snapshots from
the same chain and returns a deterministic report tied to their pinned block
numbers and hashes. Each drift item carries the previous and current observed
state, change description, evidence references, confidence category, why the
change may matter, assumptions to reassess, and follow-up validation steps.
Runtime code, storage values, proxy relationships, dependencies, authority
claims, build-verification results, observation coverage, and optional
compiler-evidenced storage layouts are included.

Drift describes observed changes and reassessment needs, not vulnerabilities
or exploitability. Missing observations remain unresolved; storage layouts
without compiler-artifact provenance remain inconclusive. An implementation
slot, admin value, beacon result, or static dependency candidate is not
upgraded into proof of active dispatch, effective authority, or runtime use.
Snapshot coverage is retained in the report so unavailable analysis is visible
alongside the comparison. Only relationships present in the input snapshots are
compared; owner/role reconstruction and execution-path drift are not fabricated
when those observations are unavailable.

## EVM bytecode decoding

The `engine::decode` API decodes legacy EVM bytecode through Cancun. It records
program counters, opcode metadata, fork availability, undefined bytes, and
PUSH immediate data. PUSH0 is available from Shanghai; fork-introduced
instructions are retained but marked unavailable when decoding for an earlier
fork. The Merge changes opcode `0x44`'s meaning from `DIFFICULTY` to
`PREVRANDAO`, without changing its availability.

Legacy EVM execution zero-pads missing bytes at the end of a truncated PUSH
instruction. The decoder follows that behavior and marks the instruction as
truncated instead of treating valid legacy bytecode as malformed. This stage
does not build basic blocks, determine reachability, resolve jumps, or infer
proxy dispatch; decoded opcode presence alone is not evidence that an
instruction executes.

The `engine::analyze_control_flow` API groups decoded instructions into basic
blocks and emits sequential, static, conditional, dynamic, and invalid jump
edges. A direct PUSH immediately before JUMP/JUMPI is the only jump target
resolved at this stage, and it is accepted only when it points to an actual
JUMPDEST instruction boundary. Dynamic jumps are left unresolved; candidate
JUMPDEST blocks that may be reached through one are marked unknown rather than
unreachable. This CFG is not stack-aware and does not establish concrete
execution paths.

The `engine::analyze_stack` API follows stack heights and abstract values over
the CFG. It checks stack underflow and the 1024-item limit, joins differing
values to unknown, and reports inconsistent merge heights. It folds a limited,
explicit set of 256-bit operations and tracks symbolic caller/address,
calldata, memory, balance, and storage-load values. Other operations remain
unknown. This is a conservative foundation, not complete EVM symbolic
execution; it does not infer concrete memory effects or prove call behavior.

The `engine::analyze_storage_and_calls` API combines the CFG and stack
propagation to report SLOAD/SSTORE and transient-storage opcode operands,
CALL/CALLCODE/DELEGATECALL/STATICCALL targets and arguments, and CREATE/CREATE2
inputs. Constant call destinations are converted to their low 160-bit address;
other targets remain abstract. The bounded memory model tracks at most 32 KiB
of exact 32-byte MSTORE values and recognizes formulas matching word-key
Solidity mappings and word-indexed dynamic arrays when their Keccak preimages
are established. It cannot infer source-level types, so it does not classify
packed-array layouts or dynamic `bytes`/`string` mapping keys. Unsupported
memory patterns, unknown offsets, and non-constant inputs remain unresolved
and are surfaced through abstract values or stack issues. These are bytecode
observations and static operand inferences: a CFG path does not prove runtime
execution, and a call opcode does not establish that a call succeeds or is
exploitable.

The `engine::analyze_proxy_execution` API adds a bytecode-backed layer to the
observation-based EIP-1967 reconstruction. It records reachable and unresolved
storage loads, and emits an implementation-dispatch candidate only when the
abstract value loaded from the EIP-1967 implementation slot flows to a
DELEGATECALL target. It correlates that path with the observed slot value at
the same chain and pinned block. A beacon-slot call remains unresolved unless
the `implementation()` selector and a link from its returned address to a
DELEGATECALL can be established; the current model does not infer that link.
Conflicting slot observations are retained, and dynamic jumps or unknown
targets remain unresolved. Chain slot values are not correlated to bytecode
when the account identity, block pinning, or code-existence observation is
inconsistent, or when an optional observed runtime hash disagrees. Static CFG
and stack evidence do not prove a path executes, and symbolic execution is
explicitly marked unavailable.

## Project and compiler behavior

The public `project::discover_project` API discovers generic Solidity trees,
Foundry projects, and conventional Hardhat and Truffle layouts. Foundry
`foundry.toml` parsing reads the default profile's `src`, `libs`, and
`remappings`, with `src` and `lib` defaults. JavaScript and TypeScript
Hardhat/Truffle configurations are never evaluated: discovery uses
`contracts/`, no custom remappings, and reports that static-configuration
limitation. Import paths and dependency graphs are represented with
project-relative paths normalized to `/`; the project root is a canonical
absolute path. Discovery bounds traversal and file sizes and does not follow
symlinks outside allowed roots.

`compiler::Solc` accepts the owned project model and sends Standard JSON to the
configured executable over stdin. It requests AST, ABI, metadata, creation and
runtime bytecode, source maps, link references, storage layout, and supported
immutable references. Outputs unsupported by older `solc` versions are
reported as informational diagnostics. Compiler warnings remain warnings;
missing required output or artifacts makes compilation unsuccessful. The
complete parsed Standard JSON output is retained so unmodeled compiler fields
are not silently discarded. The subprocess has a timeout and bounded input and
output. It does not invoke a shell or discover/download a compiler.

`compiler::build_inventory` creates serializable inventory types from successful
compilation output. Contract identities are based on normalized source path and
contract name. Bytecode is normalized to lowercase hex without a `0x` prefix;
Keccak hashes are only produced for complete hex bytecode. Relationships carry
their source evidence and remain unestablished when the compiler output does
not establish a target.

The `evm::Inspector` library API accepts an explicit HTTP(S) URL, optional
expected chain ID, request timeout, address, block selection, and requested
storage slots. It does not contain signing or state-changing calls. RPC errors
are typed and do not include the endpoint URL in their display text.

## Verification

Run the workspace quality gates from the repository root:

```sh
cargo check --workspace
cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```
