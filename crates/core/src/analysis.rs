use serde::{Deserialize, Serialize};

use crate::contract::{BlockReference, ContractRecord};
use crate::coverage::AnalysisCoverage;
use crate::evidence::Evidence;
use crate::finding::Finding;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisMetadata {
    pub engine_name: String,
    pub engine_version: String,
    pub timestamp: Option<String>,
    pub chain_id: Option<u64>,
    pub block: Option<BlockReference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub metadata: AnalysisMetadata,
    pub contracts: Vec<ContractRecord>,
    pub coverage: AnalysisCoverage,
    pub findings: Vec<Finding>,
    pub evidence: Vec<Evidence>,
}
