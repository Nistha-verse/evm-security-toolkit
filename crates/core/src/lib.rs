pub mod analysis;
pub mod contract;
pub mod coverage;
pub mod evidence;
pub mod finding;

pub use analysis::{AnalysisMetadata, AnalysisResult};
pub use contract::{BlockReference, ContractCode, ContractId, ContractOrigin, ContractRecord};
pub use coverage::{AnalysisCoverage, Capability, CapabilityStatus, CoverageEntry};
pub use evidence::{Evidence, EvidenceKind, EvidenceOrigin};
pub use finding::{Confidence, Finding, Severity, ValidationStatus};
