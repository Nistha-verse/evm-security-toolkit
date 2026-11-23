//! Deterministic analysis over already acquired, serializable EVM observations.

mod eip1967;

pub use eip1967::{
    ProxyAnalysis, ProxyDiagnostic, ProxyDiagnosticCode, ProxyRelationship, ProxyRelationshipKind,
    ProxyRelationshipStatus, decode_eip1967_address, eip1967_beacon_addresses,
    eip1967_target_addresses, reconstruct_eip1967,
};
