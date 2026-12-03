use std::collections::{BTreeMap, BTreeSet};

use evm_core::{
    BuildVerificationRecord, EvidenceKind, EvidenceOrigin, ProtocolSnapshot, SnapshotRelationship,
    SnapshotRelationshipKind, SnapshotRelationshipStatus, SnapshotValidationError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use thiserror::Error;

#[path = "snapshot_diff/storage_layout.rs"]
mod storage_layout;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeKind {
    RuntimeBytecode,
    ObservationCoverage,
    StorageSlot,
    Implementation,
    Beacon,
    ProxyAdmin,
    BeaconImplementation,
    Dependency,
    Authority,
    BuildVerification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeStatus {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeConfidence {
    DirectObservation,
    StaticCandidate,
    ValidationOutput,
    Unresolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotChangeImpact {
    RuntimeCodeChanged,
    ProxyConfigurationChanged,
    DependencyTopologyChanged,
    AuthorityTopologyChanged,
    StorageValueChanged,
    BuildVerificationChanged,
    ObservationCoverageChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotChange {
    pub kind: SnapshotChangeKind,
    pub status: SnapshotChangeStatus,
    pub subject: String,
    pub previous: Option<String>,
    pub current: Option<String>,
    pub evidence_refs: Vec<String>,
    pub confidence: SnapshotChangeConfidence,
    pub impact: SnapshotChangeImpact,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddressStorageLayout {
    pub address: String,
    pub layout: Value,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SnapshotStorageLayouts {
    pub previous: Vec<AddressStorageLayout>,
    pub current: Vec<AddressStorageLayout>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageLayoutCompatibility {
    Compatible,
    Incompatible,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageLayoutAssessment {
    pub address: String,
    pub compatibility: StorageLayoutCompatibility,
    pub details: Vec<String>,
    pub previous_evidence_refs: Vec<String>,
    pub current_evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDiff {
    pub chain_id: u64,
    pub previous_block_number: u64,
    pub previous_block_hash: String,
    pub current_block_number: u64,
    pub current_block_hash: String,
    pub changes: Vec<SnapshotChange>,
    pub storage_layouts: Vec<StorageLayoutAssessment>,
}

#[derive(Debug, Error)]
pub enum SnapshotDiffError {
    #[error("previous snapshot is invalid: {0}")]
    InvalidPreviousSnapshot(#[source] SnapshotValidationError),
    #[error("current snapshot is invalid: {0}")]
    InvalidCurrentSnapshot(#[source] SnapshotValidationError),
    #[error("snapshots belong to different chains")]
    ChainMismatch,
    #[error("current block must be later than previous block")]
    NonIncreasingBlock,
    #[error("snapshots use the same block hash at different block numbers")]
    SameBlockHash,
    #[error("runtime code observations conflict for address {address}")]
    ConflictingCodeObservations { address: String },
    #[error("runtime code hash does not match bytecode for address {address}")]
    InconsistentCodeHash { address: String },
    #[error("runtime code existence disagrees with bytecode for address {address}")]
    InconsistentCodeExistence { address: String },
    #[error("conflicting storage observations exist for {address} slot {slot}")]
    ConflictingStorageObservations { address: String, slot: String },
    #[error("storage-layout input contains an invalid address {address}")]
    InvalidStorageLayoutAddress { address: String },
    #[error("storage-layout input contains duplicate entries for address {address}")]
    DuplicateStorageLayoutInput { address: String },
    #[error("storage observation is malformed for {address} slot {slot}")]
    MalformedStorageObservation { address: String, slot: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CodeState {
    code_exists: bool,
    bytecode: String,
    code_hash: Option<String>,
    evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StorageKey {
    address: String,
    slot: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SlotState {
    value: String,
    evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RelationshipKey {
    source: String,
    kind: u8,
    target: String,
    status: u8,
    detail: String,
}

pub fn compare_snapshots(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    layouts: &SnapshotStorageLayouts,
) -> Result<SnapshotDiff, SnapshotDiffError> {
    previous
        .validate()
        .map_err(SnapshotDiffError::InvalidPreviousSnapshot)?;
    current
        .validate()
        .map_err(SnapshotDiffError::InvalidCurrentSnapshot)?;
    if previous.chain_id != current.chain_id {
        return Err(SnapshotDiffError::ChainMismatch);
    }
    let previous_block_number =
        previous
            .block
            .number
            .ok_or(SnapshotDiffError::InvalidPreviousSnapshot(
                SnapshotValidationError::UnpinnedBlock,
            ))?;
    let current_block_number =
        current
            .block
            .number
            .ok_or(SnapshotDiffError::InvalidCurrentSnapshot(
                SnapshotValidationError::UnpinnedBlock,
            ))?;
    if current_block_number <= previous_block_number {
        return Err(SnapshotDiffError::NonIncreasingBlock);
    }
    let previous_block_hash = previous
        .block
        .hash
        .clone()
        .ok_or(SnapshotDiffError::InvalidPreviousSnapshot(
            SnapshotValidationError::UnpinnedBlock,
        ))?
        .to_ascii_lowercase();
    let current_block_hash = current
        .block
        .hash
        .clone()
        .ok_or(SnapshotDiffError::InvalidCurrentSnapshot(
            SnapshotValidationError::UnpinnedBlock,
        ))?
        .to_ascii_lowercase();
    if previous_block_hash == current_block_hash {
        return Err(SnapshotDiffError::SameBlockHash);
    }

    let mut changes = Vec::new();
    diff_code(previous, current, &mut changes)?;
    diff_storage_slots(previous, current, &mut changes)?;
    diff_relationships(previous, current, &mut changes);
    diff_build_verifications(previous, current, &mut changes);
    changes.sort_by_key(|change| {
        (
            change.kind as u8,
            change.subject.to_ascii_lowercase(),
            change.status as u8,
            change.previous.clone(),
            change.current.clone(),
        )
    });
    let mut storage_layouts = storage_layout::diff_storage_layouts(previous, current, layouts)?;
    storage_layouts.sort_by_key(|assessment| assessment.address.to_ascii_lowercase());

    Ok(SnapshotDiff {
        chain_id: previous.chain_id,
        previous_block_number,
        previous_block_hash,
        current_block_number,
        current_block_hash,
        changes,
        storage_layouts,
    })
}

fn diff_code(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    changes: &mut Vec<SnapshotChange>,
) -> Result<(), SnapshotDiffError> {
    let previous_code = collect_code_states(previous)?;
    let current_code = collect_code_states(current)?;
    let addresses: BTreeSet<_> = previous_code
        .keys()
        .chain(current_code.keys())
        .cloned()
        .collect();
    for address in addresses {
        match (previous_code.get(&address), current_code.get(&address)) {
            (Some(before), Some(after))
                if before.code_exists == after.code_exists
                    && before.bytecode == after.bytecode => {}
            (Some(before), Some(after)) => changes.push(SnapshotChange {
                kind: SnapshotChangeKind::RuntimeBytecode,
                status: SnapshotChangeStatus::Changed,
                subject: address,
                previous: Some(code_description(before)),
                current: Some(code_description(after)),
                evidence_refs: union_refs(&before.evidence_refs, &after.evidence_refs),
                confidence: if !before.evidence_refs.is_empty()
                    && !after.evidence_refs.is_empty()
                {
                    SnapshotChangeConfidence::DirectObservation
                } else {
                    SnapshotChangeConfidence::Unresolved
                },
                impact: SnapshotChangeImpact::RuntimeCodeChanged,
                detail: "Observed code existence or runtime bytes changed; this is a code identity change, not an exploitability finding."
                    .to_owned(),
            }),
            (Some(before), None) => changes.push(SnapshotChange {
                kind: SnapshotChangeKind::ObservationCoverage,
                status: SnapshotChangeStatus::Removed,
                subject: address,
                previous: Some(code_description(before)),
                current: None,
                evidence_refs: before.evidence_refs.clone(),
                confidence: SnapshotChangeConfidence::Unresolved,
                impact: SnapshotChangeImpact::ObservationCoverageChanged,
                detail: "This address was present only in the previous snapshot; changed protocol state cannot be inferred from missing current coverage."
                    .to_owned(),
            }),
            (None, Some(after)) => changes.push(SnapshotChange {
                kind: SnapshotChangeKind::ObservationCoverage,
                status: SnapshotChangeStatus::Added,
                subject: address,
                previous: None,
                current: Some(code_description(after)),
                evidence_refs: after.evidence_refs.clone(),
                confidence: SnapshotChangeConfidence::Unresolved,
                impact: SnapshotChangeImpact::ObservationCoverageChanged,
                detail: "This address was present only in the current snapshot; deployment timing cannot be inferred from changed snapshot coverage."
                    .to_owned(),
            }),
            (None, None) => unreachable!(),
        }
    }
    Ok(())
}

fn collect_code_states(
    snapshot: &ProtocolSnapshot,
) -> Result<BTreeMap<String, CodeState>, SnapshotDiffError> {
    let mut code = BTreeMap::new();
    for contract in &snapshot.contracts {
        let address = normalize_address(&contract.address).ok_or_else(|| {
            SnapshotDiffError::ConflictingCodeObservations {
                address: contract.address.clone(),
            }
        })?;
        let state = CodeState {
            code_exists: contract.account.code_exists,
            bytecode: normalize_hex(&contract.account.runtime_bytecode),
            code_hash: contract
                .account
                .runtime_bytecode_keccak256
                .as_deref()
                .map(str::to_ascii_lowercase),
            evidence_refs: code_evidence_refs(
                snapshot,
                &address,
                &contract.account.runtime_bytecode,
            ),
        };
        validate_code_state(&address, &state)?;
        insert_code_state(&mut code, address, state)?;
    }
    for contract in &snapshot.related_contracts {
        let address = normalize_address(&contract.address).ok_or_else(|| {
            SnapshotDiffError::ConflictingCodeObservations {
                address: contract.address.clone(),
            }
        })?;
        let state = CodeState {
            code_exists: contract.code_exists,
            bytecode: normalize_hex(&contract.runtime_bytecode),
            code_hash: contract
                .runtime_bytecode_keccak256
                .as_deref()
                .map(str::to_ascii_lowercase),
            evidence_refs: code_evidence_refs(snapshot, &address, &contract.runtime_bytecode),
        };
        validate_code_state(&address, &state)?;
        insert_code_state(&mut code, address, state)?;
    }
    Ok(code)
}

fn validate_code_state(address: &str, state: &CodeState) -> Result<(), SnapshotDiffError> {
    if state.code_exists && (state.bytecode.is_empty() || !state.bytecode.len().is_multiple_of(2)) {
        return Err(SnapshotDiffError::InconsistentCodeExistence {
            address: address.to_owned(),
        });
    }
    if !state.code_exists && !state.bytecode.is_empty() {
        return Err(SnapshotDiffError::InconsistentCodeExistence {
            address: address.to_owned(),
        });
    }
    if state
        .code_hash
        .as_deref()
        .is_some_and(|hash| !valid_hash(hash))
    {
        return Err(SnapshotDiffError::InconsistentCodeHash {
            address: address.to_owned(),
        });
    }
    if state.code_exists {
        let Some(bytes) = decode_hex(&state.bytecode) else {
            return Err(SnapshotDiffError::InconsistentCodeExistence {
                address: address.to_owned(),
            });
        };
        let computed_hash = format!("0x{}", encode_hex(&Keccak256::digest(bytes)));
        if state
            .code_hash
            .as_deref()
            .is_some_and(|observed| !observed.eq_ignore_ascii_case(&computed_hash))
        {
            return Err(SnapshotDiffError::InconsistentCodeHash {
                address: address.to_owned(),
            });
        }
    } else if state.code_hash.is_some() {
        return Err(SnapshotDiffError::InconsistentCodeExistence {
            address: address.to_owned(),
        });
    }
    Ok(())
}

fn insert_code_state(
    states: &mut BTreeMap<String, CodeState>,
    address: String,
    mut state: CodeState,
) -> Result<(), SnapshotDiffError> {
    if let Some(existing) = states.get_mut(&address) {
        if existing.code_exists != state.code_exists
            || existing.bytecode != state.bytecode
            || (existing.code_hash.is_some()
                && state.code_hash.is_some()
                && existing.code_hash != state.code_hash)
        {
            return Err(SnapshotDiffError::ConflictingCodeObservations { address });
        }
        if existing.code_hash.is_none() {
            existing.code_hash = state.code_hash.take();
        }
        existing.evidence_refs.append(&mut state.evidence_refs);
        existing.evidence_refs.sort();
        existing.evidence_refs.dedup();
    } else {
        states.insert(address, state);
    }
    Ok(())
}

fn diff_storage_slots(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    changes: &mut Vec<SnapshotChange>,
) -> Result<(), SnapshotDiffError> {
    let before = collect_storage_slots(previous)?;
    let after = collect_storage_slots(current)?;
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
    for key in keys {
        let old = before.get(&key);
        let new = after.get(&key);
        if old.map(|value| &value.value) == new.map(|value| &value.value) {
            continue;
        }
        let status = match (old, new) {
            (Some(_), Some(_)) => SnapshotChangeStatus::Changed,
            (Some(_), None) => SnapshotChangeStatus::Removed,
            (None, Some(_)) => SnapshotChangeStatus::Added,
            (None, None) => continue,
        };
        let both_observed = old.is_some() && new.is_some();
        changes.push(SnapshotChange {
            kind: if both_observed {
                SnapshotChangeKind::StorageSlot
            } else {
                SnapshotChangeKind::ObservationCoverage
            },
            status,
            subject: format!("{}#{}", key.address, key.slot),
            previous: old.map(|value| value.value.clone()),
            current: new.map(|value| value.value.clone()),
            evidence_refs: union_refs(
                old.map(|value| value.evidence_refs.as_slice()).unwrap_or_default(),
                new.map(|value| value.evidence_refs.as_slice()).unwrap_or_default(),
            ),
            confidence: if both_observed
                && old
                .map(|value| !value.evidence_refs.is_empty())
                .unwrap_or(true)
                && new
                    .map(|value| !value.evidence_refs.is_empty())
                    .unwrap_or(true)
            {
                SnapshotChangeConfidence::DirectObservation
            } else {
                SnapshotChangeConfidence::Unresolved
            },
            impact: if both_observed {
                SnapshotChangeImpact::StorageValueChanged
            } else {
                SnapshotChangeImpact::ObservationCoverageChanged
            },
            detail: if both_observed {
                "A captured storage value changed; this observation alone does not establish a vulnerability or authorization effect."
                    .to_owned()
            } else {
                "A storage slot is present in only one snapshot; missing observation does not establish that the slot was cleared or changed."
                    .to_owned()
            },
        });
    }
    Ok(())
}

fn collect_storage_slots(
    snapshot: &ProtocolSnapshot,
) -> Result<BTreeMap<StorageKey, SlotState>, SnapshotDiffError> {
    let mut values: BTreeMap<StorageKey, SlotState> = BTreeMap::new();
    for contract in &snapshot.contracts {
        let Some(address) = normalize_address(&contract.address) else {
            continue;
        };
        for storage in &contract.storage {
            if !valid_word(&storage.slot) || !valid_word(&storage.value) {
                return Err(SnapshotDiffError::MalformedStorageObservation {
                    address,
                    slot: storage.slot.clone(),
                });
            }
            let slot = normalize_hex(&storage.slot);
            let value = normalize_hex(&storage.value);
            let key = StorageKey {
                address: address.clone(),
                slot: slot.clone(),
            };
            let mut state = SlotState {
                value: format!("0x{value}"),
                evidence_refs: storage_evidence_refs(snapshot, &address, &slot, &value),
            };
            if let Some(existing) = values.get_mut(&key) {
                if existing.value != state.value {
                    return Err(SnapshotDiffError::ConflictingStorageObservations {
                        address,
                        slot,
                    });
                }
                existing.evidence_refs.append(&mut state.evidence_refs);
                existing.evidence_refs.sort();
                existing.evidence_refs.dedup();
            } else {
                values.insert(key, state);
            }
        }
    }
    Ok(values)
}

fn diff_relationships(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    changes: &mut Vec<SnapshotChange>,
) {
    let before = collect_relationships(&previous.relationships);
    let after = collect_relationships(&current.relationships);
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
    for key in keys {
        if before.contains_key(&key) == after.contains_key(&key) {
            continue;
        }
        let (group, status, evidence) = if let Some(old) = before.get(&key) {
            (old, SnapshotChangeStatus::Removed, &previous.evidence)
        } else if let Some(new) = after.get(&key) {
            (new, SnapshotChangeStatus::Added, &current.evidence)
        } else {
            continue;
        };
        let Some(relationship) = group.first() else {
            continue;
        };
        let (kind, impact) = relation_change_kind(relationship.kind);
        let mut refs = group
            .iter()
            .flat_map(|relationship| relationship.evidence_refs.iter().cloned())
            .collect::<Vec<_>>();
        refs.sort();
        refs.dedup();
        let has_chain_evidence = refs.iter().any(|reference| {
            evidence
                .iter()
                .any(|item| item.id == *reference && item.origin == EvidenceOrigin::Chain)
        });
        let confidence = if refs.is_empty() {
            SnapshotChangeConfidence::Unresolved
        } else {
            match relationship.status {
                SnapshotRelationshipStatus::Observed if has_chain_evidence => {
                    SnapshotChangeConfidence::DirectObservation
                }
                SnapshotRelationshipStatus::Observed => SnapshotChangeConfidence::Unresolved,
                SnapshotRelationshipStatus::Candidate => SnapshotChangeConfidence::StaticCandidate,
                SnapshotRelationshipStatus::Unresolved
                | SnapshotRelationshipStatus::Conflicting => SnapshotChangeConfidence::Unresolved,
            }
        };
        let rendered = relation_description(relationship);
        changes.push(SnapshotChange {
            kind,
            status,
            subject: format!(
                "{}#{}",
                relationship.source_address.to_ascii_lowercase(),
                format!("{:?}", relationship.kind).to_ascii_lowercase()
            ),
            previous: (status == SnapshotChangeStatus::Removed).then(|| rendered.clone()),
            current: (status == SnapshotChangeStatus::Added).then_some(rendered),
            evidence_refs: refs,
            confidence,
            impact,
            detail: format!(
                "{}; this is a relationship-state change, not a vulnerability determination.",
                relationship.detail
            ),
        });
    }
}

fn collect_relationships(
    relationships: &[SnapshotRelationship],
) -> BTreeMap<RelationshipKey, Vec<&SnapshotRelationship>> {
    let mut groups = BTreeMap::new();
    for relationship in relationships {
        groups
            .entry(RelationshipKey {
                source: relationship.source_address.to_ascii_lowercase(),
                kind: relationship.kind as u8,
                target: relationship
                    .target_address
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                status: relationship.status as u8,
                detail: relationship.detail.clone(),
            })
            .or_insert_with(Vec::new)
            .push(relationship);
    }
    groups
}

fn diff_build_verifications(
    previous: &ProtocolSnapshot,
    current: &ProtocolSnapshot,
    changes: &mut Vec<SnapshotChange>,
) {
    let before = collect_build_verifications(&previous.build_verifications);
    let after = collect_build_verifications(&current.build_verifications);
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
    for key in keys {
        let old = before.get(&key).copied();
        let new = after.get(&key).copied();
        if old.zip(new).is_some_and(|(old, new)| {
            old.status == new.status
                && old.observed_runtime_keccak256 == new.observed_runtime_keccak256
                && normalized_limitations(old) == normalized_limitations(new)
        }) {
            continue;
        }
        let status = match (old, new) {
            (Some(_), Some(_)) => SnapshotChangeStatus::Changed,
            (Some(_), None) => SnapshotChangeStatus::Removed,
            (None, Some(_)) => SnapshotChangeStatus::Added,
            (None, None) => continue,
        };
        let mut refs = Vec::new();
        if let Some(old) = old {
            refs.extend(old.evidence_refs.iter().cloned());
        }
        if let Some(new) = new {
            refs.extend(new.evidence_refs.iter().cloned());
        }
        refs.sort();
        refs.dedup();
        let has_both_results = old.is_some() && new.is_some();
        changes.push(SnapshotChange {
            kind: if has_both_results {
                SnapshotChangeKind::BuildVerification
            } else {
                SnapshotChangeKind::ObservationCoverage
            },
            status,
            subject: format!("{}#{}", key.0, key.1),
            previous: old.map(build_verification_description),
            current: new.map(build_verification_description),
            evidence_refs: refs,
            confidence: if has_both_results {
                SnapshotChangeConfidence::ValidationOutput
            } else {
                SnapshotChangeConfidence::Unresolved
            },
            impact: if has_both_results {
                SnapshotChangeImpact::BuildVerificationChanged
            } else {
                SnapshotChangeImpact::ObservationCoverageChanged
            },
            detail: if has_both_results {
                "A recorded build-verification result changed; the result does not authenticate audit provenance."
                    .to_owned()
            } else {
                "A build-verification record is missing from one snapshot; absence does not establish a verification failure."
                    .to_owned()
            },
        });
    }
}

fn collect_build_verifications(
    records: &[BuildVerificationRecord],
) -> BTreeMap<(String, String), &BuildVerificationRecord> {
    records
        .iter()
        .map(|record| {
            (
                (
                    record.address.to_ascii_lowercase(),
                    record.audited_build_id.clone(),
                ),
                record,
            )
        })
        .collect()
}

fn code_description(code: &CodeState) -> String {
    if !code.code_exists {
        return "no runtime bytecode observed".to_owned();
    }
    code.code_hash
        .clone()
        .unwrap_or_else(|| format!("unhashed:0x{}", code.bytecode))
}

fn code_evidence_refs(snapshot: &ProtocolSnapshot, address: &str, bytecode: &str) -> Vec<String> {
    let prefix = format!(
        "snapshot-code:{}:{}:{}:",
        snapshot.chain_id,
        snapshot.block.hash.as_deref().unwrap_or_default(),
        address
    );
    let mut refs = snapshot
        .evidence
        .iter()
        .filter(|evidence| {
            evidence.origin == EvidenceOrigin::Chain
                && matches!(
                    evidence.kind,
                    EvidenceKind::Bytecode | EvidenceKind::ChainObservation
                )
                && evidence.id.starts_with(&prefix)
                && evidence.data.as_deref() == Some(bytecode)
        })
        .map(|evidence| evidence.id.clone())
        .collect::<Vec<_>>();
    let account_id = format!(
        "snapshot-account:{}:{}:{}",
        snapshot.chain_id,
        snapshot.block.hash.as_deref().unwrap_or_default(),
        address
    );
    if snapshot
        .evidence
        .iter()
        .any(|evidence| evidence.id == account_id && evidence.origin == EvidenceOrigin::Chain)
    {
        refs.push(account_id);
    }
    refs.sort();
    refs.dedup();
    refs
}

fn storage_evidence_refs(
    snapshot: &ProtocolSnapshot,
    address: &str,
    slot: &str,
    value: &str,
) -> Vec<String> {
    let prefix = format!(
        "snapshot-storage:{}:{}:{}:0x{slot}",
        snapshot.chain_id,
        snapshot.block.hash.as_deref().unwrap_or_default(),
        address
    );
    snapshot
        .evidence
        .iter()
        .filter(|evidence| {
            evidence.id == prefix
                && evidence.origin == EvidenceOrigin::Chain
                && evidence
                    .data
                    .as_deref()
                    .is_some_and(|data| normalize_hex(data) == value)
        })
        .map(|evidence| evidence.id.clone())
        .collect()
}

fn relation_change_kind(
    kind: SnapshotRelationshipKind,
) -> (SnapshotChangeKind, SnapshotChangeImpact) {
    match kind {
        SnapshotRelationshipKind::ImplementationSlot => (
            SnapshotChangeKind::Implementation,
            SnapshotChangeImpact::ProxyConfigurationChanged,
        ),
        SnapshotRelationshipKind::BeaconSlot => (
            SnapshotChangeKind::Beacon,
            SnapshotChangeImpact::ProxyConfigurationChanged,
        ),
        SnapshotRelationshipKind::AdminSlot => (
            SnapshotChangeKind::ProxyAdmin,
            SnapshotChangeImpact::ProxyConfigurationChanged,
        ),
        SnapshotRelationshipKind::BeaconImplementation => (
            SnapshotChangeKind::BeaconImplementation,
            SnapshotChangeImpact::ProxyConfigurationChanged,
        ),
        SnapshotRelationshipKind::Dependency => (
            SnapshotChangeKind::Dependency,
            SnapshotChangeImpact::DependencyTopologyChanged,
        ),
        SnapshotRelationshipKind::Authority => (
            SnapshotChangeKind::Authority,
            SnapshotChangeImpact::AuthorityTopologyChanged,
        ),
    }
}

fn relation_description(relationship: &SnapshotRelationship) -> String {
    let target = relationship
        .target_address
        .as_deref()
        .and_then(normalize_address)
        .unwrap_or_else(|| "unresolved".to_owned());
    format!(
        "status={:?}; target={}; {}",
        relationship.status, target, relationship.detail
    )
}

fn build_verification_description(record: &BuildVerificationRecord) -> String {
    let limitations = normalized_limitations(record);
    format!(
        "status={:?}; runtime_hash={}; limitations={}",
        record.status,
        record
            .observed_runtime_keccak256
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or_else(|| "unreported".to_owned()),
        limitations.join("; ")
    )
}

fn normalized_limitations(record: &BuildVerificationRecord) -> Vec<String> {
    let mut limitations = record.limitations.clone();
    limitations.sort();
    limitations.dedup();
    limitations
}

fn normalize_address(address: &str) -> Option<String> {
    let digits = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))?;
    (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn snapshot_has_address(snapshot: &ProtocolSnapshot, address: &str) -> bool {
    snapshot
        .contracts
        .iter()
        .any(|contract| normalize_address(&contract.address).as_deref() == Some(address))
        || snapshot
            .related_contracts
            .iter()
            .any(|contract| normalize_address(&contract.address).as_deref() == Some(address))
}

fn normalize_hex(value: &str) -> String {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value)
        .to_ascii_lowercase()
}

fn valid_hash(value: &str) -> bool {
    let Some(digits) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    else {
        return false;
    };
    digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_word(value: &str) -> bool {
    let Some(digits) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    else {
        return false;
    };
    digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    let bytes = value.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .chunks(2)
        .map(|pair| {
            let [high, low] = pair else {
                return None;
            };
            Some((hex_nibble(*high)? << 4) | hex_nibble(*low)?)
        })
        .collect()
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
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

fn union_refs(previous: &[String], current: &[String]) -> Vec<String> {
    let mut refs = previous.iter().chain(current).cloned().collect::<Vec<_>>();
    refs.sort();
    refs.dedup();
    refs
}

#[cfg(test)]
#[path = "snapshot_diff/tests.rs"]
mod tests;
