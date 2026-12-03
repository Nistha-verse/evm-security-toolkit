use super::*;
use crate::AddressStorageLayout;
use evm_core::{
    AccountExistence, AccountObservation, AddressCodeObservation, AnalysisCoverage, BlockReference,
    Capability, CapabilityStatus, CoverageEntry, DeployedContractObservation, Evidence,
    EvidenceKind, EvidenceOrigin, PROTOCOL_SNAPSHOT_SCHEMA_VERSION, ProtocolSnapshot,
    SnapshotRelationship, SnapshotRelationshipKind, SnapshotRelationshipStatus,
};
use serde_json::json;
use sha3::{Digest, Keccak256};

const ROOT: &str = "0x0000000000000000000000000000000000000001";
const RELATED: &str = "0x0000000000000000000000000000000000000002";

fn snapshot(number: u64, bytecode: &str) -> ProtocolSnapshot {
    let block = BlockReference {
        number: Some(number),
        hash: Some(format!("0x{number:064x}")),
    };
    let bytecode_hash = code_hash(bytecode);
    let mut snapshot = ProtocolSnapshot {
        schema_version: PROTOCOL_SNAPSHOT_SCHEMA_VERSION,
        chain_id: 1,
        block: block.clone(),
        contracts: vec![DeployedContractObservation {
            chain_id: 1,
            address: ROOT.to_owned(),
            block,
            account: AccountObservation {
                address: ROOT.to_owned(),
                balance_wei: "0".to_owned(),
                nonce: u64::from(!bytecode.is_empty()),
                runtime_bytecode: format!("0x{bytecode}"),
                runtime_bytecode_keccak256: (!bytecode.is_empty()).then_some(bytecode_hash.clone()),
                code_exists: !bytecode.is_empty(),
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
        evidence: Vec::new(),
        coverage: AnalysisCoverage::default(),
        build_verifications: Vec::new(),
    };
    let block_hash = snapshot
        .block
        .hash
        .as_deref()
        .expect("pinned hash")
        .to_owned();
    add_evidence(
        &mut snapshot,
        format!("snapshot-account:1:{block_hash}:{ROOT}"),
        EvidenceKind::ChainObservation,
        EvidenceOrigin::Chain,
        None,
    );
    if !bytecode.is_empty() {
        add_evidence(
            &mut snapshot,
            format!("snapshot-code:1:{block_hash}:{ROOT}:{bytecode_hash}"),
            EvidenceKind::Bytecode,
            EvidenceOrigin::Chain,
            Some(format!("0x{bytecode}")),
        );
    }
    snapshot
}

fn code_hash(bytecode: &str) -> String {
    let (pairs, remainder) = bytecode.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    let decoded = pairs
        .iter()
        .map(|[high, low]| (nibble(*high) << 4) | nibble(*low))
        .collect::<Vec<_>>();
    let hash = Keccak256::digest(decoded);
    format!("0x{}", encode_hex(&hash))
}

fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => panic!("test bytecode must be hex"),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|byte| {
            [
                char::from(DIGITS[usize::from(byte >> 4)]),
                char::from(DIGITS[usize::from(byte & 0x0f)]),
            ]
        })
        .collect()
}

fn add_evidence(
    snapshot: &mut ProtocolSnapshot,
    id: String,
    kind: EvidenceKind,
    origin: EvidenceOrigin,
    data: Option<String>,
) {
    snapshot.evidence.push(Evidence {
        id,
        kind,
        origin,
        summary: "Security drift test evidence".to_owned(),
        location: None,
        data,
    });
}

#[test]
fn runtime_drift_keeps_pinned_states_evidence_and_limits() {
    let previous = snapshot(10, "6000");
    let current = snapshot(11, "6001");
    let report = analyze_security_drift(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("analyze drift");
    let drift = report
        .drifts
        .iter()
        .find(|drift| drift.kind == SecurityDriftKind::RuntimeCodeIdentity)
        .expect("runtime identity drift");

    assert_eq!(report.previous_block_number, 10);
    assert_eq!(report.current_block_number, 11);
    assert_eq!(drift.status, SecurityDriftStatus::Changed);
    assert!(drift.previous_state.is_some());
    assert!(drift.current_state.is_some());
    assert_ne!(drift.previous_state, drift.current_state);
    assert!(!drift.evidence_refs.is_empty());
    assert_eq!(drift.confidence, DriftConfidence::DirectObservation);
    assert!(
        drift
            .why_it_matters
            .contains("does not identify a vulnerability")
    );
    assert!(!drift.assumptions_at_risk.is_empty());
    assert!(!drift.additional_validation.is_empty());
}

#[test]
fn missing_contract_coverage_is_unresolved_not_a_deployment_change() {
    let mut previous = snapshot(10, "6000");
    previous.related_contracts.push(AddressCodeObservation {
        chain_id: 1,
        address: RELATED.to_owned(),
        block: previous.block.clone(),
        runtime_bytecode: "0x6000".to_owned(),
        runtime_bytecode_keccak256: Some(code_hash("6000")),
        code_exists: true,
        rpc_method: "eth_getCode".to_owned(),
    });
    let hash = code_hash("6000");
    let block_hash = previous
        .block
        .hash
        .as_deref()
        .expect("pinned hash")
        .to_owned();
    add_evidence(
        &mut previous,
        format!("snapshot-account:1:{block_hash}:{RELATED}"),
        EvidenceKind::ChainObservation,
        EvidenceOrigin::Chain,
        None,
    );
    add_evidence(
        &mut previous,
        format!("snapshot-code:1:{block_hash}:{RELATED}:{hash}"),
        EvidenceKind::Bytecode,
        EvidenceOrigin::Chain,
        Some("0x6000".to_owned()),
    );
    let current = snapshot(11, "6000");
    let report = analyze_security_drift(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("analyze drift");
    let drift = report
        .drifts
        .iter()
        .find(|drift| drift.subject == RELATED)
        .expect("coverage drift");

    assert_eq!(drift.kind, SecurityDriftKind::ObservationCoverage);
    assert_eq!(drift.status, SecurityDriftStatus::Removed);
    assert_eq!(drift.confidence, DriftConfidence::Unresolved);
    assert!(drift.change.contains("cannot be inferred"));
}

#[test]
fn authority_drift_does_not_claim_effective_control() {
    let mut previous = snapshot(10, "6000");
    previous.evidence.push(Evidence {
        id: "authority-evidence".to_owned(),
        kind: EvidenceKind::AnalysisEngineOutput,
        origin: EvidenceOrigin::AnalysisEngine,
        summary: "Candidate authority relationship".to_owned(),
        location: None,
        data: None,
    });
    previous.relationships.push(SnapshotRelationship {
        source_address: ROOT.to_owned(),
        target_address: Some(RELATED.to_owned()),
        kind: SnapshotRelationshipKind::Authority,
        status: SnapshotRelationshipStatus::Candidate,
        evidence_refs: vec!["authority-evidence".to_owned()],
        detail: "Candidate relationship from available analysis.".to_owned(),
    });
    let current = snapshot(11, "6000");
    let report = analyze_security_drift(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("analyze drift");
    let drift = report
        .drifts
        .iter()
        .find(|drift| drift.kind == SecurityDriftKind::AuthorityRelationship)
        .expect("authority drift");

    assert_eq!(drift.status, SecurityDriftStatus::Removed);
    assert!(
        drift
            .why_it_matters
            .contains("does not alone prove effective control")
    );
    assert!(
        drift
            .additional_validation
            .iter()
            .any(|step| step.contains("authorization checks"))
    );
}

#[test]
fn incompatible_compiler_layout_is_reported_as_validation_output() {
    let previous = snapshot(10, "6000");
    let current = snapshot(11, "6000");
    let old_layout = json!({
        "storage": [{"astId": 1, "contract": "C", "label": "value", "offset": 0, "slot": "0", "type": "t_uint256"}],
        "types": {"t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"}}
    });
    let new_layout = json!({
        "storage": [{"astId": 1, "contract": "C", "label": "value", "offset": 0, "slot": "1", "type": "t_uint256"}],
        "types": {"t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"}}
    });
    let mut previous = previous;
    let mut current = current;
    add_evidence(
        &mut previous,
        "old-layout".to_owned(),
        EvidenceKind::CompilerArtifact,
        EvidenceOrigin::Compiler,
        None,
    );
    add_evidence(
        &mut current,
        "new-layout".to_owned(),
        EvidenceKind::CompilerArtifact,
        EvidenceOrigin::Compiler,
        None,
    );
    let layouts = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: old_layout,
            evidence_refs: vec!["old-layout".to_owned()],
        }],
        current: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: new_layout,
            evidence_refs: vec!["new-layout".to_owned()],
        }],
    };

    let report = analyze_security_drift(&previous, &current, &layouts).expect("analyze drift");
    let drift = report
        .drifts
        .iter()
        .find(|drift| drift.kind == SecurityDriftKind::StorageLayout)
        .expect("storage layout drift");

    assert_eq!(drift.status, SecurityDriftStatus::Changed);
    assert_eq!(drift.confidence, DriftConfidence::ValidationOutput);
    assert!(drift.previous_state.is_some());
    assert!(drift.current_state.is_some());
    assert!(drift.change.contains("removed or moved"));
    assert_eq!(drift.evidence_refs, vec!["new-layout", "old-layout"]);
    assert!(
        drift
            .additional_validation
            .iter()
            .any(|step| step.contains("structural compatibility does not prove upgrade safety"))
    );
}

#[test]
fn missing_storage_layout_is_reported_as_unresolved() {
    let mut previous = snapshot(10, "6000");
    let current = snapshot(11, "6000");
    add_evidence(
        &mut previous,
        "old-layout".to_owned(),
        EvidenceKind::CompilerArtifact,
        EvidenceOrigin::Compiler,
        None,
    );
    let layouts = SnapshotStorageLayouts {
        previous: vec![AddressStorageLayout {
            address: ROOT.to_owned(),
            layout: json!({"storage": [], "types": {}}),
            evidence_refs: vec!["old-layout".to_owned()],
        }],
        current: Vec::new(),
    };

    let report = analyze_security_drift(&previous, &current, &layouts).expect("analyze drift");
    let drift = report
        .drifts
        .iter()
        .find(|drift| drift.kind == SecurityDriftKind::StorageLayout)
        .expect("inconclusive layout assessment");

    assert_eq!(drift.status, SecurityDriftStatus::Unresolved);
    assert_eq!(drift.confidence, DriftConfidence::Unresolved);
    assert!(drift.previous_state.is_some());
    assert!(drift.current_state.is_none());
    assert!(
        drift
            .change
            .contains("Current storage layout was not supplied")
    );
}

#[test]
fn report_coverage_is_stable_when_entries_are_reordered() {
    let mut previous = snapshot(10, "6000");
    let mut current = snapshot(11, "6000");
    previous.coverage.entries = vec![
        CoverageEntry {
            capability: Capability::BytecodeAnalysis,
            status: CapabilityStatus::Available,
            detail: Some("decoded".to_owned()),
        },
        CoverageEntry {
            capability: Capability::ChainData,
            status: CapabilityStatus::Partial,
            detail: Some("selected slots only".to_owned()),
        },
    ];
    current.coverage.entries = previous.coverage.entries.clone();
    let ordered = analyze_security_drift(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("analyze ordered coverage");

    previous.coverage.entries.reverse();
    current.coverage.entries.reverse();
    let reordered = analyze_security_drift(&previous, &current, &SnapshotStorageLayouts::default())
        .expect("analyze reordered coverage");

    assert_eq!(ordered, reordered);
}
