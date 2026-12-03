use std::collections::BTreeMap;

use evm_core::{
    Capability, CapabilityStatus, Evidence, EvidenceKind, EvidenceOrigin, ProtocolSnapshot,
    SnapshotRelationship, SnapshotRelationshipKind, SnapshotRelationshipStatus,
    SnapshotValidationError,
};
use sha3::{Digest, Keccak256};
use thiserror::Error;

use crate::access::analyze_storage_and_calls;
use crate::bytecode::{DecodeError, EvmFork, OpcodeAvailability};
use crate::cfg::{BlockReachability, analyze_control_flow_hex, decoded_bytecode_bytes};
use crate::stack::analyze_stack;

#[derive(Debug, Error)]
pub enum SnapshotDependencyError {
    #[error(transparent)]
    InvalidSnapshot(#[from] SnapshotValidationError),
    #[error("invalid runtime bytecode for {address}: {source}")]
    InvalidRuntimeBytecode {
        address: String,
        #[source]
        source: DecodeError,
    },
    #[error("runtime bytecode and code-existence data disagree for {address}")]
    InconsistentRuntimeCodeObservation { address: String },
    #[error("runtime bytecode hash does not match the pinned observation for {address}")]
    InconsistentRuntimeCodeHash { address: String },
    #[error("conflicting runtime code observations exist for {address}")]
    ConflictingRuntimeCodeObservations { address: String },
    #[error("snapshot has no chain bytecode evidence for {address}")]
    MissingBytecodeEvidence { address: String },
    #[error("analysis evidence ID {id} conflicts with existing snapshot evidence")]
    ConflictingAnalysisEvidence { id: String },
}

/// Adds conservative call-target relationships inferred from captured runtime
/// bytecode. The snapshot is changed only after every contract is analyzed.
pub fn enrich_snapshot_dependencies(
    snapshot: &mut ProtocolSnapshot,
    fork: EvmFork,
) -> Result<(), SnapshotDependencyError> {
    snapshot.validate()?;
    let mut relationships = Vec::new();
    let mut evidence = Vec::new();
    let mut code_observations = BTreeMap::new();
    for contract in &snapshot.contracts {
        insert_runtime_code(
            &mut code_observations,
            RuntimeCodeObservation {
                address: &contract.address,
                bytecode: &contract.account.runtime_bytecode,
                code_hash: contract.account.runtime_bytecode_keccak256.as_deref(),
                code_exists: contract.account.code_exists,
            },
        )?;
    }
    for contract in &snapshot.related_contracts {
        insert_runtime_code(
            &mut code_observations,
            RuntimeCodeObservation {
                address: &contract.address,
                bytecode: &contract.runtime_bytecode,
                code_hash: contract.runtime_bytecode_keccak256.as_deref(),
                code_exists: contract.code_exists,
            },
        )?;
    }
    for observation in code_observations.values() {
        analyze_code_dependencies(
            snapshot,
            observation,
            fork,
            &mut relationships,
            &mut evidence,
        )?;
    }

    for item in &evidence {
        if let Some(existing) = snapshot
            .evidence
            .iter()
            .find(|existing| existing.id == item.id)
            && existing != item
        {
            return Err(SnapshotDependencyError::ConflictingAnalysisEvidence {
                id: item.id.clone(),
            });
        }
    }
    for item in evidence {
        if !snapshot.evidence.contains(&item) {
            snapshot.evidence.push(item);
        }
    }
    for relationship in relationships {
        if !snapshot.relationships.contains(&relationship) {
            snapshot.relationships.push(relationship);
        }
    }
    snapshot
        .coverage
        .entries
        .retain(|entry| entry.capability != Capability::DependencyAnalysis);
    snapshot.coverage.entries.push(evm_core::CoverageEntry {
        capability: Capability::DependencyAnalysis,
        status: CapabilityStatus::Available,
        detail: Some(format!(
            "Static external-call targets were analyzed for fork {fork:?}; unknown and dynamic targets remain unresolved."
        )),
    });
    snapshot.canonicalize();
    snapshot.validate()?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeCodeObservation<'a> {
    address: &'a str,
    bytecode: &'a str,
    code_hash: Option<&'a str>,
    code_exists: bool,
}

fn insert_runtime_code<'a>(
    observations: &mut BTreeMap<String, RuntimeCodeObservation<'a>>,
    observation: RuntimeCodeObservation<'a>,
) -> Result<(), SnapshotDependencyError> {
    let address = observation.address.to_ascii_lowercase();
    if let Some(existing) = observations.get(&address) {
        if existing.bytecode != observation.bytecode
            || existing.code_hash != observation.code_hash
            || existing.code_exists != observation.code_exists
        {
            return Err(
                SnapshotDependencyError::ConflictingRuntimeCodeObservations {
                    address: observation.address.to_owned(),
                },
            );
        }
    } else {
        observations.insert(address, observation);
    }
    Ok(())
}

fn analyze_code_dependencies(
    snapshot: &ProtocolSnapshot,
    observation: &RuntimeCodeObservation<'_>,
    fork: EvmFork,
    relationships: &mut Vec<SnapshotRelationship>,
    evidence: &mut Vec<Evidence>,
) -> Result<(), SnapshotDependencyError> {
    let graph = analyze_control_flow_hex(observation.bytecode, fork).map_err(|source| {
        SnapshotDependencyError::InvalidRuntimeBytecode {
            address: observation.address.to_owned(),
            source,
        }
    })?;
    if observation.code_exists != !graph.blocks.is_empty() {
        return Err(
            SnapshotDependencyError::InconsistentRuntimeCodeObservation {
                address: observation.address.to_owned(),
            },
        );
    }
    let code_bytes = decoded_bytecode_bytes(&graph);
    let code_hash = format!("0x{}", encode_hex(&Keccak256::digest(&code_bytes)));
    if observation
        .code_hash
        .is_some_and(|observed| normalize_hash(observed).as_deref() != Some(code_hash.as_str()))
    {
        return Err(SnapshotDependencyError::InconsistentRuntimeCodeHash {
            address: observation.address.to_owned(),
        });
    }
    if !observation.code_exists {
        return Ok(());
    }

    let code_evidence_id = code_evidence_id(snapshot, observation)?;
    let stack = analyze_stack(&graph);
    let accesses = analyze_storage_and_calls(&graph, &stack);
    for call in &accesses.calls {
        if call.reachability == BlockReachability::Unreachable
            || call.opcode_availability != OpcodeAvailability::Available
        {
            continue;
        }
        let target = call.target.as_ref().and_then(|target| target.address);
        let target_address = target.map(|address| format!("0x{}", encode_hex(&address)));
        let analysis_id = format!(
            "snapshot-dependency:{}:{}:{}:{fork:?}:{}",
            snapshot.chain_id,
            snapshot.block.hash.as_deref().unwrap_or_default(),
            observation.address.to_ascii_lowercase(),
            call.pc
        );
        let reachability = match call.reachability {
            BlockReachability::Reachable => "reachable in the static CFG",
            BlockReachability::Unknown => "of unknown static reachability",
            BlockReachability::Unreachable => "unreachable in the static CFG",
        };
        let detail = if target_address.is_some() {
            format!(
                "Static {:?} target {} at PC {} is a dependency candidate; the call is {reachability} and runtime execution is not proven.",
                call.kind,
                target_address.as_deref().unwrap_or_default(),
                call.pc
            )
        } else {
            format!(
                "Static {:?} at PC {} has an unresolved target; the call is {reachability}.",
                call.kind, call.pc
            )
        };
        let mut evidence_refs = vec![code_evidence_id.clone(), analysis_id.clone()];
        evidence_refs.sort();
        relationships.push(SnapshotRelationship {
            source_address: observation.address.to_owned(),
            target_address,
            kind: SnapshotRelationshipKind::Dependency,
            status: if target.is_some() {
                SnapshotRelationshipStatus::Candidate
            } else {
                SnapshotRelationshipStatus::Unresolved
            },
            evidence_refs,
            detail: detail.clone(),
        });
        evidence.push(Evidence {
            id: analysis_id,
            kind: EvidenceKind::AnalysisEngineOutput,
            origin: EvidenceOrigin::AnalysisEngine,
            summary: detail,
            location: Some(format!("pc:{}", call.pc)),
            data: None,
        });
    }
    Ok(())
}

fn code_evidence_id(
    snapshot: &ProtocolSnapshot,
    observation: &RuntimeCodeObservation<'_>,
) -> Result<String, SnapshotDependencyError> {
    let prefix = format!(
        "snapshot-code:{}:{}:{}:",
        snapshot.chain_id,
        snapshot.block.hash.as_deref().unwrap_or_default(),
        observation.address.to_ascii_lowercase()
    );
    snapshot
        .evidence
        .iter()
        .find(|evidence| {
            evidence.kind == EvidenceKind::Bytecode
                && evidence.origin == EvidenceOrigin::Chain
                && evidence.id.starts_with(&prefix)
                && evidence.data.as_deref() == Some(observation.bytecode)
        })
        .map(|evidence| evidence.id.clone())
        .ok_or_else(|| SnapshotDependencyError::MissingBytecodeEvidence {
            address: observation.address.to_owned(),
        })
}

fn normalize_hash(hash: &str) -> Option<String> {
    let digits = hash
        .strip_prefix("0x")
        .or_else(|| hash.strip_prefix("0X"))?;
    (digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_core::{
        AccountExistence, AccountObservation, AddressCodeObservation, AnalysisCoverage,
        BlockReference, DeployedContractObservation,
    };

    const ADDRESS: &str = "0x0000000000000000000000000000000000000010";
    const BLOCK_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn snapshot(bytecode: &str, code_exists: bool) -> ProtocolSnapshot {
        let code_evidence_id = format!("snapshot-code:1:{BLOCK_HASH}:{ADDRESS}:unreported");
        ProtocolSnapshot {
            schema_version: evm_core::PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
            chain_id: 1,
            block: BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
            contracts: vec![DeployedContractObservation {
                chain_id: 1,
                address: ADDRESS.to_owned(),
                block: BlockReference {
                    number: Some(12),
                    hash: Some(BLOCK_HASH.to_owned()),
                },
                account: AccountObservation {
                    address: ADDRESS.to_owned(),
                    balance_wei: "0".to_owned(),
                    nonce: 1,
                    runtime_bytecode: bytecode.to_owned(),
                    runtime_bytecode_keccak256: None,
                    code_exists,
                    existence: AccountExistence::ConfirmedByObservedState,
                    balance_rpc_method: "eth_getBalance".to_owned(),
                    nonce_rpc_method: "eth_getTransactionCount".to_owned(),
                    code_rpc_method: "eth_getCode".to_owned(),
                },
                storage: Vec::new(),
            }],
            related_contracts: Vec::new(),
            beacon_implementation_calls: Vec::new(),
            relationships: Vec::new(),
            evidence: if code_exists {
                vec![Evidence {
                    id: code_evidence_id,
                    kind: EvidenceKind::Bytecode,
                    origin: EvidenceOrigin::Chain,
                    summary: "Runtime bytecode evidence.".to_owned(),
                    location: Some("eth_getCode".to_owned()),
                    data: Some(bytecode.to_owned()),
                }]
            } else {
                Vec::new()
            },
            coverage: AnalysisCoverage::default(),
            build_verifications: Vec::new(),
        }
    }

    fn delegatecall_to(address: [u8; 20]) -> String {
        let mut code = vec![
            0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x7f,
        ];
        let mut word = [0; 32];
        word[12..].copy_from_slice(&address);
        code.extend(word);
        code.extend([0x60, 0xff, 0xf4, 0x00]);
        format!("0x{}", encode_hex(&code))
    }

    #[test]
    fn records_constant_targets_and_is_idempotent() {
        let address = [0x11; 20];
        let mut value = snapshot(&delegatecall_to(address), true);
        enrich_snapshot_dependencies(&mut value, EvmFork::Cancun).expect("enrich snapshot");
        assert_eq!(value.relationships.len(), 1);
        assert_eq!(
            value.relationships[0].kind,
            SnapshotRelationshipKind::Dependency
        );
        assert_eq!(
            value.relationships[0].status,
            SnapshotRelationshipStatus::Candidate
        );
        assert_eq!(
            value.relationships[0].target_address.as_deref(),
            Some("0x1111111111111111111111111111111111111111")
        );
        let first = value.clone();
        enrich_snapshot_dependencies(&mut value, EvmFork::Cancun).expect("repeat enrichment");
        assert_eq!(first, value);
        assert_eq!(
            value.coverage.status_for(Capability::DependencyAnalysis),
            Some(CapabilityStatus::Available)
        );
    }

    #[test]
    fn analyzes_related_contract_bytecode() {
        let related_address = "0x0000000000000000000000000000000000000020";
        let bytecode = delegatecall_to([0x22; 20]);
        let mut value = snapshot("0x00", true);
        value.related_contracts.push(AddressCodeObservation {
            chain_id: 1,
            address: related_address.to_owned(),
            block: value.block.clone(),
            runtime_bytecode: bytecode.clone(),
            runtime_bytecode_keccak256: None,
            code_exists: true,
            rpc_method: "eth_getCode".to_owned(),
        });
        value.evidence.push(Evidence {
            id: format!("snapshot-code:1:{BLOCK_HASH}:{related_address}:unreported"),
            kind: EvidenceKind::Bytecode,
            origin: EvidenceOrigin::Chain,
            summary: "Related runtime bytecode evidence.".to_owned(),
            location: Some("eth_getCode".to_owned()),
            data: Some(bytecode),
        });

        enrich_snapshot_dependencies(&mut value, EvmFork::Cancun).expect("enrich snapshot");

        assert_eq!(value.relationships.len(), 1);
        assert_eq!(value.relationships[0].source_address, related_address);
        assert_eq!(
            value.relationships[0].target_address.as_deref(),
            Some("0x2222222222222222222222222222222222222222")
        );
    }

    #[test]
    fn rejects_conflicting_related_bytecode_for_one_address() {
        let address = "0x0000000000000000000000000000000000000020";
        let mut value = snapshot("0x00", true);
        for bytecode in [delegatecall_to([0x22; 20]), "0x00".to_owned()] {
            value.related_contracts.push(AddressCodeObservation {
                chain_id: 1,
                address: address.to_owned(),
                block: value.block.clone(),
                runtime_bytecode: bytecode,
                runtime_bytecode_keccak256: None,
                code_exists: true,
                rpc_method: "eth_getCode".to_owned(),
            });
        }

        assert!(matches!(
            enrich_snapshot_dependencies(&mut value, EvmFork::Cancun),
            Err(SnapshotDependencyError::ConflictingRuntimeCodeObservations { .. })
        ));
    }

    #[test]
    fn keeps_unknown_call_targets_unresolved() {
        let mut code = vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00];
        code.extend([0x60, 0x00, 0x35, 0x60, 0xff, 0xf4, 0x00]);
        let mut value = snapshot(&format!("0x{}", encode_hex(&code)), true);
        enrich_snapshot_dependencies(&mut value, EvmFork::Cancun).expect("enrich snapshot");
        assert_eq!(
            value.relationships[0].status,
            SnapshotRelationshipStatus::Unresolved
        );
        assert!(value.relationships[0].target_address.is_none());
    }

    #[test]
    fn does_not_report_unreachable_static_calls() {
        let mut code = vec![0x00];
        code.extend(hex_to_bytes(
            delegatecall_to([0x11; 20])
                .strip_prefix("0x")
                .expect("bytecode prefix"),
        ));
        let mut value = snapshot(&format!("0x{}", encode_hex(&code)), true);
        enrich_snapshot_dependencies(&mut value, EvmFork::Cancun).expect("enrich snapshot");
        assert!(value.relationships.is_empty());
    }

    #[test]
    fn rejects_inconsistent_code_hash_and_malformed_bytecode() {
        let mut value = snapshot(&delegatecall_to([0x11; 20]), true);
        value.contracts[0].account.runtime_bytecode_keccak256 =
            Some(format!("0x{}", "00".repeat(32)));
        assert!(matches!(
            enrich_snapshot_dependencies(&mut value, EvmFork::Cancun),
            Err(SnapshotDependencyError::InconsistentRuntimeCodeHash { .. })
        ));

        let mut value = snapshot("0x0", true);
        assert!(matches!(
            enrich_snapshot_dependencies(&mut value, EvmFork::Cancun),
            Err(SnapshotDependencyError::InvalidRuntimeBytecode { .. })
        ));
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("valid hex byte"))
            .collect()
    }
}
