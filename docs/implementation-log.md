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
