use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use thiserror::Error;

use evm_core::{
    AccountObservation, BuildVerificationRecord, BytecodeArtifact, ContractIdentity,
    ContractInventory, Evidence, EvidenceKind, EvidenceOrigin, PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
    ProtocolSnapshot, SnapshotValidationError, SnapshotVerificationStatus,
};
use project::Project;

use crate::{CompilerError, InventoryError, Solc, build_inventory};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Match,
    Mismatch,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeBytecodeVerification {
    pub hash_comparison: VerificationStatus,
    pub exact_bytecode_comparison: VerificationStatus,
    pub normalized_template_comparison: VerificationStatus,
    pub limitations: Vec<String>,
}

#[derive(Debug, Error)]
pub enum RuntimeVerificationError {
    #[error("deployed runtime bytecode is not complete hexadecimal data")]
    InvalidObservedBytecode,
    #[error("deployed code-existence data disagrees with its runtime bytecode")]
    InconsistentCodeExistence,
    #[error("deployed runtime bytecode hash disagrees with its bytecode")]
    InconsistentObservedHash,
    #[error("compiled runtime bytecode hash disagrees with its bytecode")]
    InconsistentCompiledHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildMetadataComparison {
    pub status: VerificationStatus,
    pub differences: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditedBuildAssessment {
    pub status: VerificationStatus,
    pub build_metadata: BuildMetadataComparison,
    pub runtime_bytecode: RuntimeBytecodeVerification,
    pub limitations: Vec<String>,
}

#[derive(Debug, Error)]
pub enum ReproducibilityError {
    #[error(transparent)]
    Compiler(#[from] CompilerError),
    #[error(transparent)]
    Inventory(#[from] InventoryError),
}

#[derive(Debug, Error)]
pub enum AuditedBuildError {
    #[error(transparent)]
    Reproducibility(#[from] ReproducibilityError),
    #[error(transparent)]
    Runtime(#[from] RuntimeVerificationError),
    #[error("audited inventory does not contain contract {0}")]
    ContractNotFound(String),
    #[error("recompiled inventory does not contain contract {0}")]
    RecompiledContractNotFound(String),
}

#[derive(Debug, Error)]
pub enum SnapshotBuildVerificationError {
    #[error(transparent)]
    InvalidSnapshot(#[from] SnapshotValidationError),
    #[error(transparent)]
    Serialization(#[from] serde_json::Error),
    #[error("contract address {0} is not captured in the snapshot")]
    ContractNotObserved(String),
    #[error("build verification evidence ID {0} conflicts with existing evidence")]
    ConflictingEvidence(String),
    #[error("a different build verification already exists for this address and build")]
    ConflictingBuildVerification,
}

#[derive(Debug, Clone, Copy)]
struct ByteRange {
    start: usize,
    end: usize,
}

/// Compares an observed runtime with compiler output without stripping Solidity metadata.
///
/// The bytecode field is compared as bytes, ignoring only an optional `0x`
/// prefix and hexadecimal letter case. Link and immutable reference ranges are
/// masked solely for the template comparison; that result is not exact identity.
pub fn verify_runtime_bytecode(
    expected: &BytecodeArtifact,
    observed: &AccountObservation,
) -> Result<RuntimeBytecodeVerification, RuntimeVerificationError> {
    let (expected_hex, computed_expected_hash) = normalize_bytecode(&expected.object);
    if expected.keccak256.as_deref().is_some_and(|reported| {
        normalize_hash(reported).as_deref() != computed_expected_hash.as_deref()
    }) {
        return Err(RuntimeVerificationError::InconsistentCompiledHash);
    }
    if expected_hex.is_empty() {
        return Ok(RuntimeBytecodeVerification {
            hash_comparison: VerificationStatus::Inconclusive,
            exact_bytecode_comparison: VerificationStatus::Inconclusive,
            normalized_template_comparison: VerificationStatus::Inconclusive,
            limitations: vec![
                "Compiler output contains no deployable runtime bytecode for this contract."
                    .to_owned(),
            ],
        });
    }

    let (observed_hex, observed_hash) = normalize_bytecode(&observed.runtime_bytecode);
    if observed_hex.is_empty() {
        if !observed.code_exists {
            return Ok(RuntimeBytecodeVerification {
                hash_comparison: VerificationStatus::Mismatch,
                exact_bytecode_comparison: VerificationStatus::Mismatch,
                normalized_template_comparison: VerificationStatus::Mismatch,
                limitations: Vec::new(),
            });
        }
        return Err(RuntimeVerificationError::InconsistentCodeExistence);
    }
    if observed_hash.is_none() {
        return Err(RuntimeVerificationError::InvalidObservedBytecode);
    }
    if !observed.code_exists {
        return Err(RuntimeVerificationError::InconsistentCodeExistence);
    }
    if observed
        .runtime_bytecode_keccak256
        .as_deref()
        .is_some_and(|reported| normalize_hash(reported).as_deref() != observed_hash.as_deref())
    {
        return Err(RuntimeVerificationError::InconsistentObservedHash);
    }

    let references =
        parse_reference_ranges(&expected.link_references, true).and_then(|mut links| {
            links.extend(parse_reference_ranges(
                &expected.immutable_references,
                false,
            )?);
            Ok(merge_ranges(links))
        });
    let mut limitations = Vec::new();
    let (hash_comparison, exact_bytecode_comparison, normalized_template_comparison) =
        match references {
            Err(()) => {
                limitations
                    .push("Compiler link or immutable reference ranges are malformed.".to_owned());
                (
                    VerificationStatus::Inconclusive,
                    VerificationStatus::Inconclusive,
                    VerificationStatus::Inconclusive,
                )
            }
            Ok(ranges) if ranges.is_empty() => {
                if let Some(expected_hash) = computed_expected_hash {
                    if expected_hex == observed_hex {
                        (
                            if expected_hash == observed_hash.as_deref().unwrap_or_default() {
                                VerificationStatus::Match
                            } else {
                                VerificationStatus::Mismatch
                            },
                            VerificationStatus::Match,
                            VerificationStatus::Match,
                        )
                    } else {
                        (
                            if expected_hash == observed_hash.as_deref().unwrap_or_default() {
                                VerificationStatus::Match
                            } else {
                                VerificationStatus::Mismatch
                            },
                            VerificationStatus::Mismatch,
                            VerificationStatus::Mismatch,
                        )
                    }
                } else {
                    limitations.push(
                        "Compiler output contains unresolved or malformed bytecode placeholders."
                            .to_owned(),
                    );
                    (
                        VerificationStatus::Inconclusive,
                        VerificationStatus::Inconclusive,
                        compare_template(&expected_hex, &observed_hex, &[]),
                    )
                }
            }
            Ok(ranges) => {
                limitations.push(
                    "Linked library and immutable bytes were masked; full runtime identity is not established."
                        .to_owned(),
                );
                (
                    VerificationStatus::Inconclusive,
                    VerificationStatus::Inconclusive,
                    compare_template(&expected_hex, &observed_hex, &ranges),
                )
            }
        };
    Ok(RuntimeBytecodeVerification {
        hash_comparison,
        exact_bytecode_comparison,
        normalized_template_comparison,
        limitations,
    })
}

/// Compares source commitments, compiler settings, and compiler-produced artifacts.
///
/// Older inventories without source-content hashes remain inconclusive unless
/// another compared build property already establishes a mismatch.
pub fn compare_build_metadata(
    audited: &ContractInventory,
    reproduced: &ContractInventory,
) -> BuildMetadataComparison {
    let mut differences = Vec::new();
    let mut limitations = Vec::new();

    if audited.compiler_version != reproduced.compiler_version {
        differences.push("compiler_version".to_owned());
    }
    if audited.settings != reproduced.settings {
        differences.push("compiler_settings".to_owned());
    }
    if audited.compilation_unit.source_paths != reproduced.compilation_unit.source_paths {
        differences.push("source_paths".to_owned());
    }
    if !source_metadata_matches(audited, reproduced, &mut differences) {
        limitations.push(
            "One or more inventories lack valid source-content Keccak-256 commitments.".to_owned(),
        );
    }
    if audited.compilation_unit.id != reproduced.compilation_unit.id && !limitations.is_empty() {
        limitations.push(
            "Compilation-unit IDs cannot be compared safely without complete source commitments."
                .to_owned(),
        );
    } else if audited.compilation_unit.id != reproduced.compilation_unit.id {
        differences.push("compilation_unit_id".to_owned());
    }
    if audited.contracts != reproduced.contracts {
        differences.push("compiler_outputs".to_owned());
    }
    if audited.relationships != reproduced.relationships {
        differences.push("compiler_relationships".to_owned());
    }

    differences.sort();
    differences.dedup();
    limitations.sort();
    limitations.dedup();
    let status = if !differences.is_empty() {
        VerificationStatus::Mismatch
    } else if !limitations.is_empty() {
        VerificationStatus::Inconclusive
    } else {
        VerificationStatus::Match
    };
    BuildMetadataComparison {
        status,
        differences,
        limitations,
    }
}

/// Recompiles the project with this configured compiler and compares the full inventory.
pub fn verify_reproducible_compilation(
    solc: &Solc,
    project: &Project,
    expected: &ContractInventory,
) -> Result<BuildMetadataComparison, ReproducibilityError> {
    let reproduced = compile_inventory(solc, project)?;
    Ok(compare_build_metadata(expected, &reproduced))
}

/// Recompiles a supplied audited baseline and compares its output to deployed code.
///
/// A `Match` means the deployed runtime exactly matches the reproducibly built
/// artifact and the source/build metadata matches the supplied inventory. This
/// function cannot authenticate that the supplied baseline was independently
/// audited; that provenance must be established by the caller.
pub fn assess_audited_build_equivalence(
    solc: &Solc,
    project: &Project,
    audited: &ContractInventory,
    identity: &ContractIdentity,
    deployed: &AccountObservation,
) -> Result<AuditedBuildAssessment, AuditedBuildError> {
    let reproduced = compile_inventory(solc, project)?;
    let build_metadata = compare_build_metadata(audited, &reproduced);
    let audited_contract = audited
        .contracts
        .iter()
        .find(|contract| contract.identity == *identity)
        .ok_or_else(|| AuditedBuildError::ContractNotFound(identity.id.clone()))?;
    let reproduced_contract = reproduced
        .contracts
        .iter()
        .find(|contract| contract.identity == *identity)
        .ok_or_else(|| AuditedBuildError::RecompiledContractNotFound(identity.id.clone()))?;
    let runtime_bytecode = match (
        &audited_contract.runtime_bytecode,
        &reproduced_contract.runtime_bytecode,
    ) {
        (Some(audited_runtime), Some(reproduced_runtime))
            if audited_runtime == reproduced_runtime =>
        {
            verify_runtime_bytecode(audited_runtime, deployed)?
        }
        _ => RuntimeBytecodeVerification {
            hash_comparison: VerificationStatus::Inconclusive,
            exact_bytecode_comparison: VerificationStatus::Inconclusive,
            normalized_template_comparison: VerificationStatus::Inconclusive,
            limitations: vec![
                "The audited and reproduced runtime artifacts are missing or differ.".to_owned(),
            ],
        },
    };
    let runtime_mismatch = [
        runtime_bytecode.hash_comparison,
        runtime_bytecode.exact_bytecode_comparison,
        runtime_bytecode.normalized_template_comparison,
    ]
    .contains(&VerificationStatus::Mismatch);
    let status = if build_metadata.status == VerificationStatus::Mismatch || runtime_mismatch {
        VerificationStatus::Mismatch
    } else if build_metadata.status == VerificationStatus::Match
        && runtime_bytecode.hash_comparison == VerificationStatus::Match
        && runtime_bytecode.exact_bytecode_comparison == VerificationStatus::Match
        && runtime_bytecode.normalized_template_comparison == VerificationStatus::Match
    {
        VerificationStatus::Match
    } else {
        VerificationStatus::Inconclusive
    };
    let mut limitations = runtime_bytecode.limitations.clone();
    limitations.push(
        "The supplied inventory is treated as the audited baseline; its audit provenance is not authenticated."
            .to_owned(),
    );
    if build_metadata.status == VerificationStatus::Inconclusive {
        limitations.extend(build_metadata.limitations.iter().cloned());
    }
    limitations.sort();
    limitations.dedup();
    Ok(AuditedBuildAssessment {
        status,
        build_metadata,
        runtime_bytecode,
        limitations,
    })
}

/// Adds a validation-provenance record to a captured snapshot.
///
/// The record is bound to the code hash already observed for the address, when
/// one exists. Reapplying the same assessment is idempotent.
pub fn attach_build_verification(
    snapshot: &mut ProtocolSnapshot,
    address: &str,
    audited_build_id: &str,
    assessment: &AuditedBuildAssessment,
) -> Result<(), SnapshotBuildVerificationError> {
    snapshot.validate()?;
    let Some(normalized_address) = normalize_address(address) else {
        return Err(SnapshotBuildVerificationError::ContractNotObserved(
            address.to_owned(),
        ));
    };
    let observed_hash = snapshot
        .contracts
        .iter()
        .find(|contract| {
            normalize_address(&contract.address).as_deref() == Some(&normalized_address)
        })
        .and_then(|contract| contract.account.runtime_bytecode_keccak256.clone())
        .or_else(|| {
            snapshot
                .related_contracts
                .iter()
                .find(|contract| {
                    normalize_address(&contract.address).as_deref() == Some(&normalized_address)
                })
                .and_then(|contract| contract.runtime_bytecode_keccak256.clone())
        });
    let contract_is_observed = snapshot.contracts.iter().any(|contract| {
        normalize_address(&contract.address).as_deref() == Some(&normalized_address)
    }) || snapshot.related_contracts.iter().any(|contract| {
        normalize_address(&contract.address).as_deref() == Some(&normalized_address)
    });
    if !contract_is_observed {
        return Err(SnapshotBuildVerificationError::ContractNotObserved(
            address.to_owned(),
        ));
    }

    let block_hash = snapshot
        .block
        .hash
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let build_digest = hex::encode(Keccak256::digest(audited_build_id.as_bytes()));
    let evidence_id = format!(
        "snapshot-build-verification:{}:{}:{}:{build_digest}",
        snapshot.chain_id, block_hash, normalized_address
    );
    let evidence = Evidence {
        id: evidence_id.clone(),
        kind: EvidenceKind::ValidationResult,
        origin: EvidenceOrigin::Validation,
        summary: format!(
            "Audited-build equivalence assessment for {} is {:?}.",
            normalized_address, assessment.status
        ),
        location: Some(format!("{normalized_address}@{block_hash}")),
        data: Some(serde_json::to_string(assessment)?),
    };
    if let Some(existing) = snapshot
        .evidence
        .iter()
        .find(|existing| existing.id == evidence_id)
        && existing != &evidence
    {
        return Err(SnapshotBuildVerificationError::ConflictingEvidence(
            evidence_id,
        ));
    }

    let record = BuildVerificationRecord {
        address: normalized_address,
        audited_build_id: audited_build_id.to_owned(),
        observed_runtime_keccak256: observed_hash,
        status: assessment.status.into(),
        evidence_refs: vec![evidence_id],
        limitations: assessment.limitations.clone(),
    };
    if let Some(existing) = snapshot.build_verifications.iter().find(|existing| {
        existing.address.eq_ignore_ascii_case(&record.address)
            && existing.audited_build_id == record.audited_build_id
    }) && existing != &record
    {
        return Err(SnapshotBuildVerificationError::ConflictingBuildVerification);
    }

    let mut updated = snapshot.clone();
    updated.schema_version = PROTOCOL_SNAPSHOT_SCHEMA_VERSION;
    if !updated.evidence.contains(&evidence) {
        updated.evidence.push(evidence);
    }
    if !updated.build_verifications.contains(&record) {
        updated.build_verifications.push(record);
    }
    updated.canonicalize();
    updated.validate()?;
    *snapshot = updated;
    Ok(())
}

impl From<VerificationStatus> for SnapshotVerificationStatus {
    fn from(status: VerificationStatus) -> Self {
        match status {
            VerificationStatus::Match => Self::Match,
            VerificationStatus::Mismatch => Self::Mismatch,
            VerificationStatus::Inconclusive => Self::Inconclusive,
        }
    }
}

fn normalize_address(address: &str) -> Option<String> {
    let digits = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))?;
    (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn compile_inventory(
    solc: &Solc,
    project: &Project,
) -> Result<ContractInventory, ReproducibilityError> {
    let compilation = solc.compile(project)?;
    Ok(build_inventory(project, &compilation)?)
}

fn source_metadata_matches(
    audited: &ContractInventory,
    reproduced: &ContractInventory,
    differences: &mut Vec<String>,
) -> bool {
    let audited_by_path = audited
        .sources
        .iter()
        .map(|source| (source.path.as_str(), source))
        .collect::<std::collections::BTreeMap<_, _>>();
    let reproduced_by_path = reproduced
        .sources
        .iter()
        .map(|source| (source.path.as_str(), source))
        .collect::<std::collections::BTreeMap<_, _>>();
    if audited_by_path.keys().ne(reproduced_by_path.keys()) {
        differences.push("source_paths".to_owned());
        return true;
    }

    let mut complete = true;
    for (path, audited_source) in audited_by_path {
        let reproduced_source = reproduced_by_path[path];
        if audited_source.source_id != reproduced_source.source_id
            || audited_source.ast != reproduced_source.ast
        {
            differences.push("source_compiler_output".to_owned());
        }
        match (
            audited_source.content_keccak256.as_deref(),
            reproduced_source.content_keccak256.as_deref(),
        ) {
            (Some(audited_hash), Some(reproduced_hash))
                if valid_keccak256(audited_hash) && valid_keccak256(reproduced_hash) =>
            {
                if !audited_hash.eq_ignore_ascii_case(reproduced_hash) {
                    differences.push(format!("source_content:{path}"));
                }
            }
            _ => complete = false,
        }
    }
    complete
}

fn parse_reference_ranges(value: &Value, linked: bool) -> Result<Vec<ByteRange>, ()> {
    let object = value.as_object().ok_or(())?;
    let mut ranges = Vec::new();
    if linked {
        for libraries in object.values() {
            for references in libraries.as_object().ok_or(())?.values() {
                parse_range_array(references, &mut ranges)?;
            }
        }
    } else {
        for references in object.values() {
            parse_range_array(references, &mut ranges)?;
        }
    }
    Ok(ranges)
}

fn parse_range_array(value: &Value, ranges: &mut Vec<ByteRange>) -> Result<(), ()> {
    for reference in value.as_array().ok_or(())? {
        let start = reference
            .get("start")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(())?;
        let length = reference
            .get("length")
            .and_then(Value::as_u64)
            .and_then(|value| usize::try_from(value).ok())
            .filter(|length| *length > 0)
            .ok_or(())?;
        ranges.push(ByteRange {
            start,
            end: start.checked_add(length).ok_or(())?,
        });
    }
    Ok(())
}

fn merge_ranges(mut ranges: Vec<ByteRange>) -> Vec<ByteRange> {
    ranges.sort_by_key(|range| (range.start, range.end));
    let mut merged: Vec<ByteRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(previous) = merged.last_mut()
            && range.start <= previous.end
        {
            previous.end = previous.end.max(range.end);
        } else {
            merged.push(range);
        }
    }
    merged
}

fn compare_template(
    expected_hex: &str,
    observed_hex: &str,
    ranges: &[ByteRange],
) -> VerificationStatus {
    if expected_hex.len() != observed_hex.len() || expected_hex.len() & 1 == 1 {
        return VerificationStatus::Mismatch;
    }
    let byte_length = expected_hex.len() / 2;
    if ranges.iter().any(|range| range.end > byte_length) {
        return VerificationStatus::Inconclusive;
    }
    let mut range_index = 0;
    for byte_index in 0..byte_length {
        while ranges
            .get(range_index)
            .is_some_and(|range| byte_index >= range.end)
        {
            range_index += 1;
        }
        if ranges
            .get(range_index)
            .is_some_and(|range| (range.start..range.end).contains(&byte_index))
        {
            continue;
        }
        let start = byte_index * 2;
        let expected = &expected_hex[start..start + 2];
        let observed = &observed_hex[start..start + 2];
        if !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return VerificationStatus::Inconclusive;
        }
        if !expected.eq_ignore_ascii_case(observed) {
            return VerificationStatus::Mismatch;
        }
    }
    VerificationStatus::Match
}

fn normalize_bytecode(bytecode: &str) -> (String, Option<String>) {
    let normalized = bytecode
        .strip_prefix("0x")
        .or_else(|| bytecode.strip_prefix("0X"))
        .unwrap_or(bytecode)
        .to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() & 1 == 1
        || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return (normalized, None);
    }
    let Ok(bytes) = hex::decode(&normalized) else {
        return (normalized, None);
    };
    (
        normalized,
        Some(format!("0x{}", hex::encode(Keccak256::digest(bytes)))),
    )
}

fn normalize_hash(hash: &str) -> Option<String> {
    let digits = hash
        .strip_prefix("0x")
        .or_else(|| hash.strip_prefix("0X"))?;
    (digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn valid_keccak256(hash: &str) -> bool {
    normalize_hash(hash).is_some()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{SolcConfig, normalize_bytecode};
    use evm_core::{
        AccountExistence, AccountObservation, AnalysisCoverage, BlockReference, CompilationUnit,
        ContractIdentity, ContractSourceLocation, DeployedContractObservation, InventoryContract,
        InventorySettings, InventorySource, PROTOCOL_SNAPSHOT_SCHEMA_VERSION, ProtocolSnapshot,
    };
    use project::discover_project;
    use serde_json::{Value, json};

    fn artifact(object: &str, links: Value, immutables: Value) -> BytecodeArtifact {
        let (object, keccak256) = normalize_bytecode(object);
        BytecodeArtifact {
            object,
            keccak256,
            source_map: None,
            link_references: links,
            immutable_references: immutables,
        }
    }

    fn account(bytecode: &str, code_exists: bool) -> AccountObservation {
        let (normalized, keccak256) = normalize_bytecode(bytecode);
        AccountObservation {
            address: "0x0000000000000000000000000000000000000001".to_owned(),
            balance_wei: "0".to_owned(),
            nonce: 1,
            runtime_bytecode: format!("0x{normalized}"),
            runtime_bytecode_keccak256: keccak256,
            code_exists,
            existence: AccountExistence::ConfirmedByObservedState,
            balance_rpc_method: "eth_getBalance".to_owned(),
            nonce_rpc_method: "eth_getTransactionCount".to_owned(),
            code_rpc_method: "eth_getCode".to_owned(),
        }
    }

    fn inventory(content_hash: Option<&str>) -> ContractInventory {
        ContractInventory {
            compiler_version: "0.8.24+commit.e11b9ed9.Linux.g++".to_owned(),
            settings: InventorySettings {
                optimizer_enabled: false,
                optimizer_runs: 200,
                evm_version: Some("cancun".to_owned()),
                remappings: Vec::new(),
            },
            compilation_unit: CompilationUnit {
                id: content_hash
                    .map(|hash| format!("unit-{hash}"))
                    .unwrap_or_else(|| "unit-id".to_owned()),
                source_paths: vec!["src/A.sol".to_owned()],
            },
            sources: vec![InventorySource {
                path: "src/A.sol".to_owned(),
                content_keccak256: content_hash.map(str::to_owned),
                source_id: Some(0),
                ast: Some(json!({"nodeType": "SourceUnit"})),
            }],
            contracts: vec![InventoryContract {
                identity: ContractIdentity::new("src/A.sol", "A"),
                source_id: Some(0),
                compiler_version: "0.8.24+commit.e11b9ed9.Linux.g++".to_owned(),
                abi: Value::Array(Vec::new()),
                creation_bytecode: None,
                runtime_bytecode: None,
                metadata: None,
                storage_layout: None,
                source_location: Some(ContractSourceLocation {
                    start: 0,
                    length: 1,
                    source_id: Some(0),
                }),
            }],
            relationships: Vec::new(),
        }
    }

    #[test]
    fn compares_runtime_hash_and_exact_bytes_without_metadata_stripping() {
        let expected = artifact("0x60006000f3a164736f6c6343000818", json!({}), json!({}));
        let mut deployed = account("0x60006000f3a164736f6c6343000818", true);
        let verification =
            verify_runtime_bytecode(&expected, &deployed).expect("verify matching code");
        assert_eq!(verification.hash_comparison, VerificationStatus::Match);
        assert_eq!(
            verification.exact_bytecode_comparison,
            VerificationStatus::Match
        );
        assert_eq!(
            verification.normalized_template_comparison,
            VerificationStatus::Match
        );

        deployed.runtime_bytecode = "0x60006000f3a164736f6c6343000819".to_owned();
        deployed.runtime_bytecode_keccak256 = normalize_bytecode(&deployed.runtime_bytecode).1;
        let verification =
            verify_runtime_bytecode(&expected, &deployed).expect("verify changed code");
        assert_eq!(verification.hash_comparison, VerificationStatus::Mismatch);
        assert_eq!(
            verification.exact_bytecode_comparison,
            VerificationStatus::Mismatch
        );

        let absent = account("0x", false);
        let no_runtime = artifact("", json!({}), json!({}));
        let verification =
            verify_runtime_bytecode(&no_runtime, &absent).expect("verify abstract contract");
        assert_eq!(
            verification.exact_bytecode_comparison,
            VerificationStatus::Inconclusive
        );
    }

    #[test]
    fn masks_link_and_immutable_ranges_only_for_template_comparison() {
        let link_placeholder = "__$1234567890123456789012345678901234$__";
        assert_eq!(link_placeholder.len(), 40);
        let expected_linked = artifact(
            &format!("60{link_placeholder}00"),
            json!({"src/Library.sol": {"Library": [{"start": 1, "length": 20}]}}),
            json!({}),
        );
        let deployed_linked = account(&format!("0x60{}00", "11".repeat(20)), true);
        let verification = verify_runtime_bytecode(&expected_linked, &deployed_linked)
            .expect("verify linked template");
        assert_eq!(
            verification.hash_comparison,
            VerificationStatus::Inconclusive
        );
        assert_eq!(
            verification.exact_bytecode_comparison,
            VerificationStatus::Inconclusive
        );
        assert_eq!(
            verification.normalized_template_comparison,
            VerificationStatus::Match
        );

        let expected_immutable = artifact(
            &format!("60{}00", "00".repeat(32)),
            json!({}),
            json!({"7": [{"start": 1, "length": 32}]}),
        );
        let deployed_immutable = account(&format!("0x60{}00", "22".repeat(32)), true);
        let verification = verify_runtime_bytecode(&expected_immutable, &deployed_immutable)
            .expect("verify immutable template");
        assert_eq!(
            verification.hash_comparison,
            VerificationStatus::Inconclusive
        );
        assert_eq!(
            verification.exact_bytecode_comparison,
            VerificationStatus::Inconclusive
        );
        assert_eq!(
            verification.normalized_template_comparison,
            VerificationStatus::Match
        );
    }

    #[test]
    fn rejects_inconsistent_hashes_and_keeps_malformed_references_inconclusive() {
        let expected = artifact(
            "60006000f3",
            json!({"src/Library.sol": {"Library": [{"start": 40, "length": 20}]}}),
            json!({}),
        );
        let deployed = account("0x60006000f3", true);
        let verification =
            verify_runtime_bytecode(&expected, &deployed).expect("handle invalid references");
        assert_eq!(
            verification.hash_comparison,
            VerificationStatus::Inconclusive
        );
        assert_eq!(
            verification.normalized_template_comparison,
            VerificationStatus::Inconclusive
        );

        let mut inconsistent = account("0x60006000f3", true);
        inconsistent.runtime_bytecode_keccak256 = Some(format!("0x{}", "00".repeat(32)));
        assert!(matches!(
            verify_runtime_bytecode(&artifact("60006000f3", json!({}), json!({})), &inconsistent),
            Err(RuntimeVerificationError::InconsistentObservedHash)
        ));
    }

    #[test]
    fn source_build_comparison_reports_mismatch_and_missing_evidence() {
        let hash_a = format!("0x{}", "11".repeat(32));
        let hash_b = format!("0x{}", "22".repeat(32));
        let first = inventory(Some(&hash_a));
        let same = inventory(Some(&hash_a));
        assert_eq!(
            compare_build_metadata(&first, &same).status,
            VerificationStatus::Match
        );

        let changed = inventory(Some(&hash_b));
        let comparison = compare_build_metadata(&first, &changed);
        assert_eq!(comparison.status, VerificationStatus::Mismatch);
        assert!(
            comparison
                .differences
                .contains(&"compilation_unit_id".to_owned())
        );
        assert!(
            comparison
                .differences
                .contains(&"source_content:src/A.sol".to_owned())
        );

        let mut changed_settings = same.clone();
        changed_settings.settings.optimizer_enabled = true;
        let comparison = compare_build_metadata(&same, &changed_settings);
        assert_eq!(comparison.status, VerificationStatus::Mismatch);
        assert!(
            comparison
                .differences
                .contains(&"compiler_settings".to_owned())
        );

        let legacy = inventory(None);
        let comparison = compare_build_metadata(&legacy, &legacy);
        assert_eq!(comparison.status, VerificationStatus::Inconclusive);
        assert!(!comparison.limitations.is_empty());
    }

    #[test]
    fn attaches_build_verification_to_snapshot_idempotently() {
        let deployed = account("0x6000", true);
        let block = BlockReference {
            number: Some(12),
            hash: Some(format!("0x{}", "aa".repeat(32))),
        };
        let mut snapshot = ProtocolSnapshot {
            schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
            chain_id: 1,
            block: block.clone(),
            contracts: vec![DeployedContractObservation {
                chain_id: 1,
                address: deployed.address.clone(),
                block,
                account: deployed,
                storage: Vec::new(),
            }],
            related_contracts: Vec::new(),
            beacon_implementation_calls: Vec::new(),
            relationships: Vec::new(),
            evidence: Vec::new(),
            coverage: AnalysisCoverage::default(),
            build_verifications: Vec::new(),
        };
        let assessment = AuditedBuildAssessment {
            status: VerificationStatus::Inconclusive,
            build_metadata: BuildMetadataComparison {
                status: VerificationStatus::Inconclusive,
                differences: Vec::new(),
                limitations: vec!["Source commitment unavailable.".to_owned()],
            },
            runtime_bytecode: RuntimeBytecodeVerification {
                hash_comparison: VerificationStatus::Match,
                exact_bytecode_comparison: VerificationStatus::Match,
                normalized_template_comparison: VerificationStatus::Match,
                limitations: Vec::new(),
            },
            limitations: vec!["Audit provenance is unauthenticated.".to_owned()],
        };
        attach_build_verification(
            &mut snapshot,
            "0x0000000000000000000000000000000000000001",
            "build-1",
            &assessment,
        )
        .expect("attach build assessment");
        snapshot.validate().expect("validate attached assessment");
        assert_eq!(
            snapshot.build_verifications[0].status,
            SnapshotVerificationStatus::Inconclusive
        );
        assert_eq!(
            snapshot.build_verifications[0].observed_runtime_keccak256,
            Some(format!(
                "0x{}",
                hex::encode(Keccak256::digest(hex::decode("6000").unwrap()))
            ))
        );

        let once = snapshot.clone();
        attach_build_verification(
            &mut snapshot,
            "0x0000000000000000000000000000000000000001",
            "build-1",
            &assessment,
        )
        .expect("reapply build assessment");
        assert_eq!(snapshot, once);
    }

    #[test]
    fn reproducibly_compiles_and_assesses_a_real_solc_artifact_when_available() {
        let solc = Solc::new(SolcConfig::new("solc"));
        let Ok(version) = solc.version() else {
            eprintln!("Skipping reproducibility integration: solc is unavailable.");
            return;
        };
        let directory = tempfile::tempdir().expect("temporary source project");
        let source = format!(
            "pragma solidity >= {}.{}.{} < {}.{}.0; contract A {{ function value() external pure returns (uint256) {{ return 1; }} }}",
            version.version.major,
            version.version.minor,
            version.version.patch,
            version.version.major,
            version.version.minor + 1,
        );
        fs::write(directory.path().join("A.sol"), source).expect("write Solidity source");
        let project = discover_project(directory.path()).expect("discover Solidity project");
        let compilation = solc.compile(&project).expect("compile Solidity project");
        let audited = build_inventory(&project, &compilation).expect("build inventory");

        let reproducibility = verify_reproducible_compilation(&solc, &project, &audited)
            .expect("recompile audited project");
        assert_eq!(reproducibility.status, VerificationStatus::Match);
        assert!(audited.sources[0].content_keccak256.is_some());

        let contract = &audited.contracts[0];
        let runtime = contract
            .runtime_bytecode
            .as_ref()
            .expect("compiled runtime artifact");
        let deployed = account(&format!("0x{}", runtime.object), true);
        let assessment = assess_audited_build_equivalence(
            &solc,
            &project,
            &audited,
            &contract.identity,
            &deployed,
        )
        .expect("assess audited build equivalence");
        assert_eq!(assessment.status, VerificationStatus::Match);
        assert_eq!(
            assessment.runtime_bytecode.exact_bytecode_comparison,
            VerificationStatus::Match
        );
        assert!(
            assessment
                .limitations
                .iter()
                .any(|limitation| limitation.contains("audit provenance is not authenticated"))
        );

        let block = BlockReference {
            number: Some(12),
            hash: Some(format!("0x{}", "aa".repeat(32))),
        };
        let mut snapshot = ProtocolSnapshot {
            schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
            chain_id: 1,
            block: block.clone(),
            contracts: vec![DeployedContractObservation {
                chain_id: 1,
                address: deployed.address.clone(),
                block,
                account: deployed.clone(),
                storage: Vec::new(),
            }],
            related_contracts: Vec::new(),
            beacon_implementation_calls: Vec::new(),
            relationships: Vec::new(),
            evidence: Vec::new(),
            coverage: AnalysisCoverage::default(),
            build_verifications: Vec::new(),
        };
        attach_build_verification(
            &mut snapshot,
            &deployed.address,
            &audited.compilation_unit.id,
            &assessment,
        )
        .expect("record build verification");
        snapshot.validate().expect("validate verification record");
        let once = snapshot.clone();
        attach_build_verification(
            &mut snapshot,
            &deployed.address,
            &audited.compilation_unit.id,
            &assessment,
        )
        .expect("repeat build verification");
        assert_eq!(snapshot, once);
    }
}
