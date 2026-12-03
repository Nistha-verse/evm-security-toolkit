pub mod analysis;
pub mod contract;
pub mod coverage;
pub mod evidence;
pub mod finding;
pub mod inventory;
pub mod observation;
pub mod snapshot;

pub use analysis::{AnalysisMetadata, AnalysisResult};
pub use contract::{BlockReference, ContractCode, ContractId, ContractOrigin, ContractRecord};
pub use coverage::{AnalysisCoverage, Capability, CapabilityStatus, CoverageEntry};
pub use evidence::{Evidence, EvidenceKind, EvidenceOrigin};
pub use finding::{Confidence, Finding, Severity, ValidationStatus};
pub use inventory::{
    BytecodeArtifact, CompilationUnit, ContractIdentity, ContractInventory, ContractSourceLocation,
    InventoryContract, InventoryEntity, InventoryRelationship, InventorySettings, InventorySource,
    RelationshipEvidence, RelationshipKind, RelationshipStatus,
};
pub use observation::{
    AccountExistence, AccountObservation, AddressCodeObservation, DeployedContractObservation,
    EIP1967_ADMIN_SLOT, EIP1967_BEACON_SLOT, EIP1967_IMPLEMENTATION_SLOT,
    Eip1967TargetObservations, ReadOnlyCallFailure, ReadOnlyCallObservation, ReadOnlyCallResult,
    StorageObservationOrigin, StorageSlotObservation,
};
pub use snapshot::{
    BuildVerificationRecord, PROTOCOL_SNAPSHOT_SCHEMA_VERSION, ProtocolSnapshot,
    SnapshotRelationship, SnapshotRelationshipKind, SnapshotRelationshipStatus,
    SnapshotValidationError, SnapshotVerificationStatus,
};
