//! Deterministic analysis over already acquired, serializable EVM observations.

mod bytecode;
mod eip1967;

pub use bytecode::{
    DecodeError, EvmFork, Instruction, Opcode, OpcodeAvailability, OpcodeMetadata, decode,
    decode_hex, opcode_metadata,
};
pub use eip1967::{
    ProxyAnalysis, ProxyDiagnostic, ProxyDiagnosticCode, ProxyRelationship, ProxyRelationshipKind,
    ProxyRelationshipStatus, decode_eip1967_address, eip1967_beacon_addresses,
    eip1967_target_addresses, reconstruct_eip1967,
};
