//! Deterministic analysis over already acquired, serializable EVM observations.

mod access;
mod bytecode;
mod cfg;
mod eip1967;
mod proxy_execution;
mod security_drift;
mod snapshot_dependencies;
mod snapshot_diff;
mod stack;
mod trust_authority;

pub use access::{
    CallKind, CallOpcodeObservation, CallTarget, CreationKind, CreationOpcodeObservation,
    StorageCallAnalysis, StorageOpcodeObservation, StorageOperation, analyze_storage_and_calls,
};
pub use bytecode::{
    DecodeError, EvmFork, Instruction, Opcode, OpcodeAvailability, OpcodeMetadata, decode,
    decode_hex, opcode_metadata,
};
pub use cfg::{
    BasicBlock, BlockReachability, ControlFlowEdge, ControlFlowEdgeFeasibility,
    ControlFlowEdgeKind, ControlFlowGraph, analyze_control_flow, analyze_control_flow_hex,
    analyze_control_flow_hex_with_stack, analyze_control_flow_with_stack,
};
pub use eip1967::{
    ProxyAnalysis, ProxyDiagnostic, ProxyDiagnosticCode, ProxyRelationship, ProxyRelationshipKind,
    ProxyRelationshipStatus, decode_eip1967_address, eip1967_beacon_addresses,
    eip1967_target_addresses, reconstruct_eip1967,
};
pub use proxy_execution::{
    ProxyDispatchPath, ProxyDispatchRoute, ProxyDispatchStatus, ProxyExecutionAnalysis,
    ProxyExecutionDiagnostic, ProxyExecutionDiagnosticCode, ProxyExecutionError, ProxyStorageLoad,
    analyze_proxy_execution,
};
pub use security_drift::{
    DriftConfidence, SecurityDrift, SecurityDriftError, SecurityDriftKind, SecurityDriftReport,
    SecurityDriftStatus, analyze_security_drift,
};
pub use snapshot_dependencies::{SnapshotDependencyError, enrich_snapshot_dependencies};
pub use snapshot_diff::{
    AddressStorageLayout, SnapshotChange, SnapshotChangeConfidence, SnapshotChangeImpact,
    SnapshotChangeKind, SnapshotChangeStatus, SnapshotDiff, SnapshotDiffError,
    SnapshotStorageLayouts, StorageLayoutAssessment, StorageLayoutCompatibility, compare_snapshots,
};
pub use stack::{
    AbstractValue, BlockStackState, CreationScheme, EvmWord, InstructionStackState, StackAnalysis,
    StackEffect, StackHeight, StackIssue, StackIssueKind, StorageSpace, SymbolicValue,
    analyze_stack, stack_effect,
};
pub use trust_authority::{
    AuthorityEffectiveness, TrustAuthorityError, TrustAuthorityGraph, TrustEdge, TrustEdgeKind,
    TrustEvidenceLevel, TrustNode, TrustNodeKind, reconstruct_trust_authority,
};
