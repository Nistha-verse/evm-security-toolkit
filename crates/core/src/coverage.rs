use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    SourceCompilation,
    SourceAnalysis,
    BytecodeAnalysis,
    ChainData,
    SnapshotCollection,
    HistoricalState,
    DependencyAnalysis,
    AuthorityAnalysis,
    SymbolicExecution,
    Fuzzing,
    ExternalValidation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Available,
    Partial,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageEntry {
    pub capability: Capability,
    pub status: CapabilityStatus,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisCoverage {
    pub entries: Vec<CoverageEntry>,
}

impl AnalysisCoverage {
    pub fn is_complete(&self) -> bool {
        self.entries
            .iter()
            .all(|entry| entry.status == CapabilityStatus::Available)
    }

    pub fn status_for(&self, capability: Capability) -> Option<CapabilityStatus> {
        self.entries
            .iter()
            .find(|entry| entry.capability == capability)
            .map(|entry| entry.status)
    }
}
