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
