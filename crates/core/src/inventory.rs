use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ContractIdentity {
    /// Deterministic identity scoped by normalized source path and contract name.
    pub id: String,
    /// Project-relative source path normalized with `/` separators.
    pub source_path: String,
    pub name: String,
}

impl ContractIdentity {
    pub fn new(source_path: impl Into<String>, name: impl Into<String>) -> Self {
        let source_path = source_path.into();
        let name = name.into();
        let id = format!("{source_path}:{name}");
        Self {
            id,
            source_path,
            name,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilationUnit {
    pub id: String,
    pub source_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventorySource {
    /// Project-relative source path normalized with `/` separators.
    pub path: String,
    /// Keccak-256 of the UTF-8 source contents, when available.
    #[serde(default)]
    pub content_keccak256: Option<String>,
    pub source_id: Option<u64>,
    pub ast: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BytecodeArtifact {
    /// Lowercase hex without a `0x` prefix; Solidity link placeholders are retained.
    pub object: String,
    /// Lowercase Keccak-256 digest when `object` is complete valid hex bytecode.
    pub keccak256: Option<String>,
    pub source_map: Option<String>,
    pub link_references: Value,
    pub immutable_references: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSourceLocation {
    pub start: u64,
    pub length: u64,
    pub source_id: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventoryContract {
    pub identity: ContractIdentity,
    pub source_id: Option<u64>,
    pub compiler_version: String,
    pub abi: Value,
    pub creation_bytecode: Option<BytecodeArtifact>,
    pub runtime_bytecode: Option<BytecodeArtifact>,
    pub metadata: Option<String>,
    pub storage_layout: Option<Value>,
    pub source_location: Option<ContractSourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventorySettings {
    pub optimizer_enabled: bool,
    pub optimizer_runs: u32,
    pub evm_version: Option<String>,
    pub remappings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryEntity {
    SourceFile { path: String },
    Contract { identity: ContractIdentity },
    CompilationUnit { id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipKind {
    SourceImports,
    SourceDeclaresContract,
    ContractInherits,
    ContractReferencesLibrary,
    ContractPartOfCompilationUnit,
    CompilationUnitContainsSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipEvidence {
    DeclaredSource,
    CompilerDerived,
    CompilationInput,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipStatus {
    Established,
    NotEstablished,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryRelationship {
    pub from: InventoryEntity,
    pub to: Option<InventoryEntity>,
    pub kind: RelationshipKind,
    pub evidence: RelationshipEvidence,
    pub status: RelationshipStatus,
    /// Raw compiler/source identity for a target that could not be established.
    pub unresolved_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContractInventory {
    pub compiler_version: String,
    pub settings: InventorySettings,
    pub compilation_unit: CompilationUnit,
    pub sources: Vec<InventorySource>,
    pub contracts: Vec<InventoryContract>,
    pub relationships: Vec<InventoryRelationship>,
}
