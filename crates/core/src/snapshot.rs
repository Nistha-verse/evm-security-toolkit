use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::contract::BlockReference;
use crate::coverage::AnalysisCoverage;
use crate::evidence::Evidence;
use crate::observation::{
    AddressCodeObservation, DeployedContractObservation, ReadOnlyCallObservation,
};

const LEGACY_PROTOCOL_SNAPSHOT_SCHEMA_VERSION: u16 = 1;
pub const PROTOCOL_SNAPSHOT_SCHEMA_VERSION: u16 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRelationshipKind {
    ImplementationSlot,
    BeaconSlot,
    AdminSlot,
    BeaconImplementation,
    Dependency,
    Authority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRelationshipStatus {
    Observed,
    Candidate,
    Unresolved,
    Conflicting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRelationship {
    pub source_address: String,
    pub target_address: Option<String>,
    pub kind: SnapshotRelationshipKind,
    pub status: SnapshotRelationshipStatus,
    pub evidence_refs: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotVerificationStatus {
    Match,
    Mismatch,
    Inconclusive,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildVerificationRecord {
    pub address: String,
    pub audited_build_id: String,
    pub observed_runtime_keccak256: Option<String>,
    pub status: SnapshotVerificationStatus,
    pub evidence_refs: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolSnapshot {
    pub schema_version: u16,
    pub chain_id: u64,
    pub block: BlockReference,
    pub contracts: Vec<DeployedContractObservation>,
    pub related_contracts: Vec<AddressCodeObservation>,
    pub beacon_implementation_calls: Vec<ReadOnlyCallObservation>,
    pub relationships: Vec<SnapshotRelationship>,
    pub evidence: Vec<Evidence>,
    pub coverage: AnalysisCoverage,
    #[serde(default)]
    pub build_verifications: Vec<BuildVerificationRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotValidationError {
    UnsupportedSchemaVersion,
    EmptyContracts,
    UnpinnedBlock,
    InvalidBlockHash,
    InvalidAddress,
    InconsistentContractAddress,
    DuplicateContractAddress,
    ChainMismatch,
    BlockMismatch,
    InvalidRelationshipSource,
    DuplicateEvidenceId,
    MissingRelationshipEvidence,
    InvalidBuildVerification,
    DuplicateBuildVerification,
    MissingBuildVerificationEvidence,
}

impl std::fmt::Display for SnapshotValidationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::UnsupportedSchemaVersion => "unsupported protocol snapshot schema version",
            Self::EmptyContracts => "protocol snapshot must contain at least one contract",
            Self::UnpinnedBlock => "protocol snapshot must include a block number and hash",
            Self::InvalidBlockHash => "protocol snapshot block hash must be 32-byte hexadecimal",
            Self::InvalidAddress => "protocol snapshot contains an invalid address",
            Self::InconsistentContractAddress => {
                "contract address differs from its account observation address"
            }
            Self::DuplicateContractAddress => {
                "protocol snapshot contains a duplicate contract address"
            }
            Self::ChainMismatch => "protocol snapshot observations contain different chain IDs",
            Self::BlockMismatch => "protocol snapshot observations are not pinned to one block",
            Self::InvalidRelationshipSource => {
                "snapshot relationship source is not an observed contract"
            }
            Self::DuplicateEvidenceId => "protocol snapshot contains duplicate evidence IDs",
            Self::MissingRelationshipEvidence => {
                "snapshot relationship references missing evidence"
            }
            Self::InvalidBuildVerification => {
                "snapshot build verification does not match an observed contract"
            }
            Self::DuplicateBuildVerification => {
                "snapshot contains duplicate build verification records"
            }
            Self::MissingBuildVerificationEvidence => {
                "snapshot build verification references missing or non-validation evidence"
            }
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for SnapshotValidationError {}

impl ProtocolSnapshot {
    pub fn validate(&self) -> Result<(), SnapshotValidationError> {
        if !matches!(
            self.schema_version,
            LEGACY_PROTOCOL_SNAPSHOT_SCHEMA_VERSION | PROTOCOL_SNAPSHOT_SCHEMA_VERSION
        ) || (self.schema_version == LEGACY_PROTOCOL_SNAPSHOT_SCHEMA_VERSION
            && !self.build_verifications.is_empty())
        {
            return Err(SnapshotValidationError::UnsupportedSchemaVersion);
        }
        if self.contracts.is_empty() {
            return Err(SnapshotValidationError::EmptyContracts);
        }
        if self.block.number.is_none() {
            return Err(SnapshotValidationError::UnpinnedBlock);
        }
        let Some(block_hash) = self.block.hash.as_deref() else {
            return Err(SnapshotValidationError::UnpinnedBlock);
        };
        if !valid_hash(block_hash) {
            return Err(SnapshotValidationError::InvalidBlockHash);
        }

        let mut contract_addresses = BTreeSet::new();
        for contract in &self.contracts {
            let Some(address) = normalize_address(&contract.address) else {
                return Err(SnapshotValidationError::InvalidAddress);
            };
            if normalize_address(&contract.account.address).as_deref() != Some(address.as_str()) {
                return Err(SnapshotValidationError::InconsistentContractAddress);
            }
            if !contract_addresses.insert(address) {
                return Err(SnapshotValidationError::DuplicateContractAddress);
            }
            if contract.chain_id != self.chain_id {
                return Err(SnapshotValidationError::ChainMismatch);
            }
            if !same_block(&contract.block, &self.block) {
                return Err(SnapshotValidationError::BlockMismatch);
            }
        }

        for observation in &self.related_contracts {
            let Some(address) = normalize_address(&observation.address) else {
                return Err(SnapshotValidationError::InvalidAddress);
            };
            contract_addresses.insert(address);
            if observation.chain_id != self.chain_id {
                return Err(SnapshotValidationError::ChainMismatch);
            }
            if !same_block(&observation.block, &self.block) {
                return Err(SnapshotValidationError::BlockMismatch);
            }
        }

        for call in &self.beacon_implementation_calls {
            if normalize_address(&call.to).is_none() {
                return Err(SnapshotValidationError::InvalidAddress);
            }
            if call.chain_id != self.chain_id {
                return Err(SnapshotValidationError::ChainMismatch);
            }
            if !same_block(&call.block, &self.block) {
                return Err(SnapshotValidationError::BlockMismatch);
            }
        }

        let evidence_ids = self
            .evidence
            .iter()
            .map(|evidence| evidence.id.as_str())
            .collect::<BTreeSet<_>>();
        if evidence_ids.len() != self.evidence.len() {
            return Err(SnapshotValidationError::DuplicateEvidenceId);
        }
        for relationship in &self.relationships {
            let Some(source) = normalize_address(&relationship.source_address) else {
                return Err(SnapshotValidationError::InvalidAddress);
            };
            if !contract_addresses.contains(&source) {
                return Err(SnapshotValidationError::InvalidRelationshipSource);
            }
            if relationship
                .target_address
                .as_deref()
                .is_some_and(|target| normalize_address(target).is_none())
            {
                return Err(SnapshotValidationError::InvalidAddress);
            }
            if relationship
                .evidence_refs
                .iter()
                .any(|reference| !evidence_ids.contains(reference.as_str()))
            {
                return Err(SnapshotValidationError::MissingRelationshipEvidence);
            }
        }
        let mut build_verification_keys = BTreeSet::new();
        for verification in &self.build_verifications {
            let Some(address) = normalize_address(&verification.address) else {
                return Err(SnapshotValidationError::InvalidAddress);
            };
            if verification.audited_build_id.trim().is_empty()
                || !contract_addresses.contains(&address)
            {
                return Err(SnapshotValidationError::InvalidBuildVerification);
            }
            if let Some(observed_hash) = verification.observed_runtime_keccak256.as_deref() {
                if !valid_hash(observed_hash) {
                    return Err(SnapshotValidationError::InvalidBuildVerification);
                }
                let account_hash = self
                    .contracts
                    .iter()
                    .find(|contract| {
                        normalize_address(&contract.address).as_deref() == Some(address.as_str())
                    })
                    .and_then(|contract| contract.account.runtime_bytecode_keccak256.as_deref());
                let related_hash = self
                    .related_contracts
                    .iter()
                    .find(|contract| {
                        normalize_address(&contract.address).as_deref() == Some(address.as_str())
                    })
                    .and_then(|contract| contract.runtime_bytecode_keccak256.as_deref());
                let observed_code_hash = account_hash.or(related_hash);
                if observed_code_hash.is_none_or(|hash| !hash.eq_ignore_ascii_case(observed_hash)) {
                    return Err(SnapshotValidationError::InvalidBuildVerification);
                }
            }
            if !build_verification_keys.insert((address, verification.audited_build_id.as_str())) {
                return Err(SnapshotValidationError::DuplicateBuildVerification);
            }
            if verification.evidence_refs.is_empty()
                || verification.evidence_refs.iter().any(|reference| {
                    !self.evidence.iter().any(|evidence| {
                        evidence.id == *reference
                            && evidence.origin == crate::evidence::EvidenceOrigin::Validation
                            && evidence.kind == crate::evidence::EvidenceKind::ValidationResult
                    })
                })
            {
                return Err(SnapshotValidationError::MissingBuildVerificationEvidence);
            }
        }
        Ok(())
    }

    pub fn canonicalize(&mut self) {
        for contract in &mut self.contracts {
            contract.storage.sort_by(|left, right| {
                (
                    left.slot.to_ascii_lowercase(),
                    left.origin as u8,
                    left.value.to_ascii_lowercase(),
                    left.rpc_method.as_str(),
                )
                    .cmp(&(
                        right.slot.to_ascii_lowercase(),
                        right.origin as u8,
                        right.value.to_ascii_lowercase(),
                        right.rpc_method.as_str(),
                    ))
            });
        }
        self.contracts
            .sort_by_key(|contract| contract.address.to_ascii_lowercase());
        self.related_contracts.sort_by_key(|observation| {
            (
                observation.address.to_ascii_lowercase(),
                observation.runtime_bytecode_keccak256.clone(),
                observation.runtime_bytecode.to_ascii_lowercase(),
                observation.code_exists,
                observation.rpc_method.clone(),
            )
        });
        self.related_contracts.dedup();
        self.beacon_implementation_calls.sort_by_key(|call| {
            let result = match &call.result {
                crate::observation::ReadOnlyCallResult::Returned { return_data } => {
                    (0, return_data.clone())
                }
                crate::observation::ReadOnlyCallResult::Failed { reason } => {
                    (1, format!("{reason:?}"))
                }
            };
            (
                call.to.to_ascii_lowercase(),
                call.input.to_ascii_lowercase(),
                result,
                call.rpc_method.clone(),
            )
        });
        self.beacon_implementation_calls.dedup();
        for relationship in &mut self.relationships {
            relationship.evidence_refs.sort();
            relationship.evidence_refs.dedup();
        }
        self.relationships.sort_by_key(|relationship| {
            (
                relationship.source_address.to_ascii_lowercase(),
                relationship.kind as u8,
                relationship
                    .target_address
                    .as_deref()
                    .unwrap_or_default()
                    .to_ascii_lowercase(),
                relationship.status as u8,
                relationship.evidence_refs.clone(),
                relationship.detail.clone(),
            )
        });
        for verification in &mut self.build_verifications {
            verification.evidence_refs.sort();
            verification.evidence_refs.dedup();
        }
        self.build_verifications.sort_by_key(|verification| {
            (
                verification.address.to_ascii_lowercase(),
                verification.audited_build_id.clone(),
            )
        });
        self.evidence.sort_by(|left, right| left.id.cmp(&right.id));
        self.evidence.dedup();
        self.coverage.entries.sort_by_key(|entry| {
            (
                entry.capability as u8,
                entry.status as u8,
                entry.detail.clone(),
            )
        });
    }
}

fn same_block(left: &BlockReference, right: &BlockReference) -> bool {
    left.number == right.number
        && left
            .hash
            .as_deref()
            .zip(right.hash.as_deref())
            .is_some_and(|(left, right)| left.eq_ignore_ascii_case(right))
}

fn normalize_address(address: &str) -> Option<String> {
    let digits = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))?;
    (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

fn valid_hash(hash: &str) -> bool {
    let digits = hash.strip_prefix("0x").or_else(|| hash.strip_prefix("0X"));
    digits.is_some_and(|digits| {
        digits.len() == 64 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observation::{AccountExistence, AccountObservation};

    const BLOCK_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn contract(address: &str, block: BlockReference) -> DeployedContractObservation {
        DeployedContractObservation {
            chain_id: 1,
            address: address.to_owned(),
            block,
            account: AccountObservation {
                address: address.to_owned(),
                balance_wei: "0".to_owned(),
                nonce: 0,
                runtime_bytecode: "0x".to_owned(),
                runtime_bytecode_keccak256: None,
                code_exists: false,
                existence: AccountExistence::UndeterminedWithoutProof,
                balance_rpc_method: "eth_getBalance".to_owned(),
                nonce_rpc_method: "eth_getTransactionCount".to_owned(),
                code_rpc_method: "eth_getCode".to_owned(),
            },
            storage: Vec::new(),
        }
    }

    fn snapshot(contracts: Vec<DeployedContractObservation>) -> ProtocolSnapshot {
        ProtocolSnapshot {
            schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
            chain_id: 1,
            block: BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
            contracts,
            related_contracts: Vec::new(),
            beacon_implementation_calls: Vec::new(),
            relationships: Vec::new(),
            evidence: Vec::new(),
            coverage: AnalysisCoverage::default(),
            build_verifications: Vec::new(),
        }
    }

    #[test]
    fn requires_a_single_pinned_chain_block() {
        let mut value = snapshot(vec![contract(
            "0x0000000000000000000000000000000000000001",
            BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
        )]);
        value.block.hash = None;
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::UnpinnedBlock)
        );

        value.block.hash = Some(BLOCK_HASH.to_owned());
        value.contracts[0].block.hash =
            Some("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned());
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::BlockMismatch)
        );
    }

    #[test]
    fn rejects_duplicate_contract_addresses_without_case_sensitivity() {
        let value = snapshot(vec![
            contract(
                "0x0000000000000000000000000000000000000001",
                BlockReference {
                    number: Some(12),
                    hash: Some(BLOCK_HASH.to_owned()),
                },
            ),
            contract(
                "0X0000000000000000000000000000000000000001",
                BlockReference {
                    number: Some(12),
                    hash: Some(BLOCK_HASH.to_owned()),
                },
            ),
        ]);
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::DuplicateContractAddress)
        );
    }

    #[test]
    fn validates_schema_chain_and_relationship_evidence() {
        let address = "0x0000000000000000000000000000000000000001";
        let block = BlockReference {
            number: Some(12),
            hash: Some(BLOCK_HASH.to_owned()),
        };
        let mut value = snapshot(vec![contract(address, block)]);
        value.schema_version += 1;
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::UnsupportedSchemaVersion)
        );

        value.schema_version = PROTOCOL_SNAPSHOT_SCHEMA_VERSION;
        value.contracts[0].chain_id = 2;
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::ChainMismatch)
        );

        value.contracts[0].chain_id = value.chain_id;
        value.relationships.push(SnapshotRelationship {
            source_address: address.to_owned(),
            target_address: None,
            kind: SnapshotRelationshipKind::ImplementationSlot,
            status: SnapshotRelationshipStatus::Unresolved,
            evidence_refs: vec!["missing-evidence".to_owned()],
            detail: "No slot target was established.".to_owned(),
        });
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::MissingRelationshipEvidence)
        );
    }

    #[test]
    fn reads_legacy_snapshot_without_build_verification_records() {
        let address = "0x0000000000000000000000000000000000000001";
        let mut legacy = snapshot(vec![contract(
            address,
            BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
        )]);
        legacy.schema_version = LEGACY_PROTOCOL_SNAPSHOT_SCHEMA_VERSION;
        let mut value = serde_json::to_value(legacy).expect("serialize legacy snapshot");
        value
            .as_object_mut()
            .expect("snapshot object")
            .remove("build_verifications");
        let restored: ProtocolSnapshot =
            serde_json::from_value(value).expect("deserialize legacy snapshot");
        assert!(restored.build_verifications.is_empty());
        assert_eq!(restored.validate(), Ok(()));
    }

    #[test]
    fn validates_build_verification_evidence_and_identity() {
        let address = "0x0000000000000000000000000000000000000001";
        let mut value = snapshot(vec![contract(
            address,
            BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
        )]);
        value.evidence.push(Evidence {
            id: "build-verification".to_owned(),
            kind: crate::evidence::EvidenceKind::ValidationResult,
            origin: crate::evidence::EvidenceOrigin::Validation,
            summary: "Build verification was inconclusive.".to_owned(),
            location: None,
            data: None,
        });
        value.build_verifications.push(BuildVerificationRecord {
            address: address.to_owned(),
            audited_build_id: "audit-1".to_owned(),
            observed_runtime_keccak256: None,
            status: SnapshotVerificationStatus::Inconclusive,
            evidence_refs: vec!["build-verification".to_owned()],
            limitations: vec!["No runtime code was observed.".to_owned()],
        });
        assert_eq!(value.validate(), Ok(()));

        value.evidence[0].origin = crate::evidence::EvidenceOrigin::Chain;
        value.evidence[0].kind = crate::evidence::EvidenceKind::ChainObservation;
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::MissingBuildVerificationEvidence)
        );
        value.evidence[0].origin = crate::evidence::EvidenceOrigin::Validation;
        value.evidence[0].kind = crate::evidence::EvidenceKind::ValidationResult;
        value.build_verifications[0].evidence_refs = vec!["missing".to_owned()];
        assert_eq!(
            value.validate(),
            Err(SnapshotValidationError::MissingBuildVerificationEvidence)
        );
    }

    #[test]
    fn canonicalization_produces_stable_serialization() {
        let first = contract(
            "0x0000000000000000000000000000000000000001",
            BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
        );
        let second = contract(
            "0x0000000000000000000000000000000000000002",
            BlockReference {
                number: Some(12),
                hash: Some(BLOCK_HASH.to_owned()),
            },
        );
        let mut left = snapshot(vec![first.clone(), second.clone()]);
        let mut right = snapshot(vec![second, first]);
        left.canonicalize();
        right.canonicalize();
        assert_eq!(
            serde_json::to_string(&left).expect("serialize snapshot"),
            serde_json::to_string(&right).expect("serialize snapshot")
        );
    }
}
