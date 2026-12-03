use std::collections::BTreeMap;

use evm_core::{
    AnalysisCoverage, BlockReference, Capability, CapabilityStatus, CoverageEntry, EvidenceOrigin,
    ProtocolSnapshot, SnapshotRelationship, SnapshotRelationshipKind, SnapshotRelationshipStatus,
    SnapshotValidationError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustNodeKind {
    CapturedContract,
    RelatedAddress,
    ReferencedAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustNode {
    pub address: String,
    pub kind: TrustNodeKind,
    pub code_exists: Option<bool>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustEdgeKind {
    ImplementationSlotValue,
    BeaconSlotValue,
    AdminSlotValue,
    BeaconImplementationResult,
    CallTargetCandidate,
    AuthorityClaim,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustEvidenceLevel {
    DirectObservation,
    StaticReconstruction,
    Inference,
    UnresolvedHypothesis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityEffectiveness {
    NotApplicable,
    NotEstablished,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEdge {
    pub source_address: String,
    pub target_address: Option<String>,
    pub kind: TrustEdgeKind,
    pub relationship_status: SnapshotRelationshipStatus,
    pub evidence_level: TrustEvidenceLevel,
    pub authority_effectiveness: AuthorityEffectiveness,
    pub evidence_refs: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAuthorityGraph {
    pub chain_id: u64,
    pub block: BlockReference,
    pub nodes: Vec<TrustNode>,
    pub edges: Vec<TrustEdge>,
    pub coverage: AnalysisCoverage,
}

#[derive(Debug, Error)]
pub enum TrustAuthorityError {
    #[error("snapshot is invalid: {0}")]
    InvalidSnapshot(#[from] SnapshotValidationError),
    #[error("conflicting account-code observations exist for {address}")]
    ConflictingCodeObservations { address: String },
}

/// Projects a pinned snapshot into a provenance-aware trust and authority graph.
///
/// Stored admin-slot values remain observations; this function does not infer
/// effective upgrade authority from them.
pub fn reconstruct_trust_authority(
    snapshot: &ProtocolSnapshot,
) -> Result<TrustAuthorityGraph, TrustAuthorityError> {
    snapshot.validate()?;
    let mut nodes = BTreeMap::new();
    for contract in &snapshot.contracts {
        let address = normalize_address(&contract.address).ok_or_else(|| {
            TrustAuthorityError::ConflictingCodeObservations {
                address: contract.address.clone(),
            }
        })?;
        insert_node(
            &mut nodes,
            TrustNode {
                evidence_refs: address_evidence_refs(snapshot, &address),
                address,
                kind: TrustNodeKind::CapturedContract,
                code_exists: Some(contract.account.code_exists),
            },
        )?;
    }
    for contract in &snapshot.related_contracts {
        let address = normalize_address(&contract.address).ok_or_else(|| {
            TrustAuthorityError::ConflictingCodeObservations {
                address: contract.address.clone(),
            }
        })?;
        insert_node(
            &mut nodes,
            TrustNode {
                evidence_refs: address_evidence_refs(snapshot, &address),
                address,
                kind: TrustNodeKind::RelatedAddress,
                code_exists: Some(contract.code_exists),
            },
        )?;
    }

    let evidence_levels = snapshot
        .evidence
        .iter()
        .map(|evidence| (evidence.id.as_str(), evidence.origin))
        .collect::<BTreeMap<_, _>>();
    let mut edges = Vec::with_capacity(snapshot.relationships.len());
    for relationship in &snapshot.relationships {
        let source_address = normalize_address(&relationship.source_address).ok_or_else(|| {
            TrustAuthorityError::ConflictingCodeObservations {
                address: relationship.source_address.clone(),
            }
        })?;
        let target_address = relationship
            .target_address
            .as_deref()
            .map(|address| {
                normalize_address(address).ok_or_else(|| {
                    TrustAuthorityError::ConflictingCodeObservations {
                        address: address.to_owned(),
                    }
                })
            })
            .transpose()?;
        if let Some(target) = target_address.as_deref()
            && !nodes.contains_key(target)
        {
            nodes.insert(
                target.to_owned(),
                TrustNode {
                    address: target.to_owned(),
                    kind: TrustNodeKind::ReferencedAddress,
                    code_exists: None,
                    evidence_refs: Vec::new(),
                },
            );
        }
        let mut evidence_refs = relationship.evidence_refs.clone();
        evidence_refs.sort();
        evidence_refs.dedup();
        edges.push(TrustEdge {
            source_address,
            target_address,
            kind: edge_kind(relationship.kind),
            relationship_status: relationship.status,
            evidence_level: evidence_level(relationship, &evidence_levels),
            authority_effectiveness: authority_effectiveness(relationship),
            evidence_refs,
            detail: relationship.detail.clone(),
        });
    }
    edges.sort_by(|left, right| {
        (
            left.kind as u8,
            &left.source_address,
            &left.target_address,
            left.relationship_status as u8,
            left.evidence_level as u8,
            &left.detail,
            &left.evidence_refs,
        )
            .cmp(&(
                right.kind as u8,
                &right.source_address,
                &right.target_address,
                right.relationship_status as u8,
                right.evidence_level as u8,
                &right.detail,
                &right.evidence_refs,
            ))
    });
    edges.dedup();

    let mut block = snapshot.block.clone();
    if let Some(hash) = block.hash.as_mut() {
        *hash = hash.to_ascii_lowercase();
    }
    let coverage = authority_coverage(snapshot, &edges);
    Ok(TrustAuthorityGraph {
        chain_id: snapshot.chain_id,
        block,
        nodes: nodes.into_values().collect(),
        edges,
        coverage,
    })
}

fn insert_node(
    nodes: &mut BTreeMap<String, TrustNode>,
    mut node: TrustNode,
) -> Result<(), TrustAuthorityError> {
    if let Some(existing) = nodes.get_mut(&node.address) {
        if existing.code_exists.is_some()
            && node.code_exists.is_some()
            && existing.code_exists != node.code_exists
        {
            return Err(TrustAuthorityError::ConflictingCodeObservations {
                address: node.address,
            });
        }
        if existing.code_exists.is_none() {
            existing.code_exists = node.code_exists;
        }
        if node.kind == TrustNodeKind::CapturedContract {
            existing.kind = TrustNodeKind::CapturedContract;
        }
        existing.evidence_refs.append(&mut node.evidence_refs);
        existing.evidence_refs.sort();
        existing.evidence_refs.dedup();
    } else {
        node.evidence_refs.sort();
        node.evidence_refs.dedup();
        nodes.insert(node.address.clone(), node);
    }
    Ok(())
}

fn address_evidence_refs(snapshot: &ProtocolSnapshot, address: &str) -> Vec<String> {
    let block_hash = snapshot.block.hash.as_deref().unwrap_or_default();
    let account_id = format!(
        "snapshot-account:{}:{block_hash}:{address}",
        snapshot.chain_id
    );
    let code_prefix = format!(
        "snapshot-code:{}:{block_hash}:{address}:",
        snapshot.chain_id
    );
    let mut refs = snapshot
        .evidence
        .iter()
        .filter(|evidence| {
            evidence.origin == EvidenceOrigin::Chain
                && (evidence.id == account_id || evidence.id.starts_with(&code_prefix))
        })
        .map(|evidence| evidence.id.clone())
        .collect::<Vec<_>>();
    refs.sort();
    refs.dedup();
    refs
}

fn edge_kind(kind: SnapshotRelationshipKind) -> TrustEdgeKind {
    match kind {
        SnapshotRelationshipKind::ImplementationSlot => TrustEdgeKind::ImplementationSlotValue,
        SnapshotRelationshipKind::BeaconSlot => TrustEdgeKind::BeaconSlotValue,
        SnapshotRelationshipKind::AdminSlot => TrustEdgeKind::AdminSlotValue,
        SnapshotRelationshipKind::BeaconImplementation => TrustEdgeKind::BeaconImplementationResult,
        SnapshotRelationshipKind::Dependency => TrustEdgeKind::CallTargetCandidate,
        SnapshotRelationshipKind::Authority => TrustEdgeKind::AuthorityClaim,
    }
}

fn evidence_level(
    relationship: &SnapshotRelationship,
    evidence_origins: &BTreeMap<&str, EvidenceOrigin>,
) -> TrustEvidenceLevel {
    if relationship.evidence_refs.is_empty()
        || matches!(
            relationship.status,
            SnapshotRelationshipStatus::Unresolved | SnapshotRelationshipStatus::Conflicting
        )
    {
        return TrustEvidenceLevel::UnresolvedHypothesis;
    }
    let origins = relationship
        .evidence_refs
        .iter()
        .filter_map(|reference| evidence_origins.get(reference.as_str()))
        .copied()
        .collect::<Vec<_>>();
    if relationship.kind == SnapshotRelationshipKind::Dependency {
        return if origins.contains(&EvidenceOrigin::AnalysisEngine) {
            TrustEvidenceLevel::StaticReconstruction
        } else {
            TrustEvidenceLevel::Inference
        };
    }
    if origins.contains(&EvidenceOrigin::Chain) {
        return TrustEvidenceLevel::DirectObservation;
    }
    if origins.contains(&EvidenceOrigin::AnalysisEngine) {
        return TrustEvidenceLevel::StaticReconstruction;
    }
    TrustEvidenceLevel::Inference
}

fn authority_effectiveness(relationship: &SnapshotRelationship) -> AuthorityEffectiveness {
    match relationship.kind {
        SnapshotRelationshipKind::AdminSlot | SnapshotRelationshipKind::Authority => {
            if matches!(
                relationship.status,
                SnapshotRelationshipStatus::Unresolved | SnapshotRelationshipStatus::Conflicting
            ) {
                AuthorityEffectiveness::Unresolved
            } else {
                AuthorityEffectiveness::NotEstablished
            }
        }
        _ => AuthorityEffectiveness::NotApplicable,
    }
}

fn authority_coverage(snapshot: &ProtocolSnapshot, edges: &[TrustEdge]) -> AnalysisCoverage {
    let has_authority_evidence = edges.iter().any(|edge| {
        matches!(
            edge.kind,
            TrustEdgeKind::AdminSlotValue | TrustEdgeKind::AuthorityClaim
        ) && !edge.evidence_refs.is_empty()
    });
    let mut coverage = snapshot.coverage.clone();
    coverage
        .entries
        .retain(|entry| entry.capability != Capability::AuthorityAnalysis);
    coverage.entries.push(CoverageEntry {
        capability: Capability::AuthorityAnalysis,
        status: if has_authority_evidence {
            CapabilityStatus::Partial
        } else {
            CapabilityStatus::Unavailable
        },
        detail: Some(if has_authority_evidence {
            "The graph includes evidence-backed admin-slot values or authority claims. Effective control, owners, roles, beacon administrators, and privileged functions are not established.".to_owned()
        } else {
            "No authority-specific evidence is present. Owners, roles, administrative control, and privileged functions remain unobserved.".to_owned()
        }),
    });
    coverage.entries.sort_by_key(|entry| {
        (
            entry.capability as u8,
            entry.status as u8,
            entry.detail.clone(),
        )
    });
    coverage
}

fn normalize_address(address: &str) -> Option<String> {
    let digits = address
        .strip_prefix("0x")
        .or_else(|| address.strip_prefix("0X"))?;
    (digits.len() == 40 && digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| format!("0x{}", digits.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use evm_core::{
        AccountExistence, AccountObservation, AnalysisCoverage, DeployedContractObservation,
        Evidence, EvidenceKind,
    };

    const SOURCE: &str = "0x0000000000000000000000000000000000000001";
    const TARGET: &str = "0x0000000000000000000000000000000000000002";
    const BLOCK_HASH: &str = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn snapshot() -> ProtocolSnapshot {
        let block = BlockReference {
            number: Some(12),
            hash: Some(BLOCK_HASH.to_owned()),
        };
        ProtocolSnapshot {
            schema_version: evm_core::PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
            chain_id: 1,
            block: block.clone(),
            contracts: vec![DeployedContractObservation {
                chain_id: 1,
                address: SOURCE.to_owned(),
                block,
                account: AccountObservation {
                    address: SOURCE.to_owned(),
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
            }],
            related_contracts: Vec::new(),
            beacon_implementation_calls: Vec::new(),
            relationships: Vec::new(),
            evidence: Vec::new(),
            coverage: AnalysisCoverage::default(),
            build_verifications: Vec::new(),
        }
    }

    fn add_relationship(
        snapshot: &mut ProtocolSnapshot,
        kind: SnapshotRelationshipKind,
        status: SnapshotRelationshipStatus,
        target: Option<&str>,
        evidence_id: Option<&str>,
        origin: EvidenceOrigin,
    ) {
        let evidence_refs = evidence_id
            .map(|id| {
                snapshot.evidence.push(Evidence {
                    id: id.to_owned(),
                    kind: if origin == EvidenceOrigin::AnalysisEngine {
                        EvidenceKind::AnalysisEngineOutput
                    } else {
                        EvidenceKind::ChainObservation
                    },
                    origin,
                    summary: "Trust graph test evidence".to_owned(),
                    location: None,
                    data: None,
                });
                vec![id.to_owned()]
            })
            .unwrap_or_default();
        snapshot.relationships.push(SnapshotRelationship {
            source_address: SOURCE.to_owned(),
            target_address: target.map(str::to_owned),
            kind,
            status,
            evidence_refs,
            detail: "Relationship supplied by the pinned snapshot.".to_owned(),
        });
    }

    #[test]
    fn admin_slot_is_a_direct_observation_not_effective_authority() {
        let mut snapshot = snapshot();
        add_relationship(
            &mut snapshot,
            SnapshotRelationshipKind::AdminSlot,
            SnapshotRelationshipStatus::Observed,
            Some(TARGET),
            Some("admin-slot-evidence"),
            EvidenceOrigin::Chain,
        );

        let graph = reconstruct_trust_authority(&snapshot).expect("reconstruct trust graph");
        let edge = graph.edges.first().expect("admin slot edge");
        assert_eq!(edge.kind, TrustEdgeKind::AdminSlotValue);
        assert_eq!(edge.evidence_level, TrustEvidenceLevel::DirectObservation);
        assert_eq!(
            edge.authority_effectiveness,
            AuthorityEffectiveness::NotEstablished
        );
        assert_eq!(graph.nodes.len(), 2);
        assert_eq!(graph.nodes[1].kind, TrustNodeKind::ReferencedAddress);
        assert_eq!(
            graph.coverage.status_for(Capability::AuthorityAnalysis),
            Some(CapabilityStatus::Partial)
        );
    }

    #[test]
    fn dependency_edges_are_static_candidates_not_authority() {
        let mut snapshot = snapshot();
        add_relationship(
            &mut snapshot,
            SnapshotRelationshipKind::Dependency,
            SnapshotRelationshipStatus::Candidate,
            Some(TARGET),
            Some("dependency-analysis"),
            EvidenceOrigin::AnalysisEngine,
        );
        let graph = reconstruct_trust_authority(&snapshot).expect("reconstruct trust graph");
        let edge = graph.edges.first().expect("dependency edge");
        assert_eq!(edge.kind, TrustEdgeKind::CallTargetCandidate);
        assert_eq!(
            edge.evidence_level,
            TrustEvidenceLevel::StaticReconstruction
        );
        assert_eq!(
            edge.authority_effectiveness,
            AuthorityEffectiveness::NotApplicable
        );
        assert_eq!(
            graph.coverage.status_for(Capability::AuthorityAnalysis),
            Some(CapabilityStatus::Unavailable)
        );
    }

    #[test]
    fn graph_output_is_stable_when_snapshot_relationships_are_reordered() {
        let mut snapshot = snapshot();
        add_relationship(
            &mut snapshot,
            SnapshotRelationshipKind::AdminSlot,
            SnapshotRelationshipStatus::Observed,
            Some(TARGET),
            Some("admin-slot-evidence"),
            EvidenceOrigin::Chain,
        );
        add_relationship(
            &mut snapshot,
            SnapshotRelationshipKind::Dependency,
            SnapshotRelationshipStatus::Candidate,
            Some("0x0000000000000000000000000000000000000003"),
            Some("dependency-analysis"),
            EvidenceOrigin::AnalysisEngine,
        );
        let mut reordered = snapshot.clone();
        reordered.relationships.reverse();

        assert_eq!(
            reconstruct_trust_authority(&snapshot).expect("build ordered graph"),
            reconstruct_trust_authority(&reordered).expect("build reordered graph")
        );
    }

    #[test]
    fn absent_authority_data_stays_unavailable_and_unresolved_edges_stay_explicit() {
        let empty_graph = reconstruct_trust_authority(&snapshot()).expect("empty trust graph");
        assert_eq!(
            empty_graph
                .coverage
                .status_for(Capability::AuthorityAnalysis),
            Some(CapabilityStatus::Unavailable)
        );
        assert!(empty_graph.edges.is_empty());

        let mut snapshot = snapshot();
        add_relationship(
            &mut snapshot,
            SnapshotRelationshipKind::Authority,
            SnapshotRelationshipStatus::Unresolved,
            None,
            None,
            EvidenceOrigin::AnalysisEngine,
        );
        let graph = reconstruct_trust_authority(&snapshot).expect("reconstruct unresolved graph");
        let edge = graph.edges.first().expect("unresolved authority edge");
        assert_eq!(
            edge.evidence_level,
            TrustEvidenceLevel::UnresolvedHypothesis
        );
        assert_eq!(
            edge.authority_effectiveness,
            AuthorityEffectiveness::Unresolved
        );
    }

    #[test]
    fn rejects_conflicting_root_and_related_code_observations() {
        let mut snapshot = snapshot();
        snapshot
            .related_contracts
            .push(evm_core::AddressCodeObservation {
                chain_id: 1,
                address: SOURCE.to_owned(),
                block: snapshot.block.clone(),
                runtime_bytecode: "0x6000".to_owned(),
                runtime_bytecode_keccak256: None,
                code_exists: true,
                rpc_method: "eth_getCode".to_owned(),
            });
        assert!(matches!(
            reconstruct_trust_authority(&snapshot),
            Err(TrustAuthorityError::ConflictingCodeObservations { .. })
        ));
    }
}
