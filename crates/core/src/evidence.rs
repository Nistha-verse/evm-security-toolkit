use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    SourceCode,
    Bytecode,
    CompilerArtifact,
    ChainObservation,
    AnalysisEngineOutput,
    ValidationResult,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOrigin {
    LocalFile,
    Compiler,
    Chain,
    AnalysisEngine,
    Validation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub kind: EvidenceKind,
    pub origin: EvidenceOrigin,
    pub summary: String,
    pub location: Option<String>,
    pub data: Option<String>,
}
